<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 07 — Relay protocol (relayproto, node ↔ relay, node ↔ node punching, path selection)

Release: subspace **v0.5.8** (commit f90ed2f). Copyright (c) 2026, Mirae Research.

This document is the wire contract between a **client** (`subspace` daemon) and a **relay**
(`relay serve`), and between two clients for hole punching. It also specifies the client's path
selection, since relay behaviour (freshness windows, status codes) only works with a client that
follows it. The coordinator side (relay tranche, enrollment, `POST /api/v1/relay/sync`, tickets
in the network map) is in `08-relay-coordinator.md`.

Sources (relative to the snapshot root): `core/relayproto/relayproto.go`, `core/api/api.go`,
`relay/engine/{engine,limit,usage,sync}.go`, `relay/cmd/relay/main.go`, `client/relaynet/
{relaynet,paths,magicsock,forwarder}.go`, `client/daemon/{daemon,apply,wiring,paths,sync}.go`,
`server/coord/netmap.go`, `server/ca/ca.go`, `docs/relay.md` ("v0.5.8 additions"). Tests:
`core/relayproto/relayproto_test.go`, `relay/engine/{engine,budget,revoke,bindcheck,limits,
serves,small}_test.go`, `client/relaynet/{frames,magicsock,paths,paths_traffic,punch2,register,
held,relaynet}_test.go`, `test/relay/{interop,upgrade,fallback}_test.go`. Deterministic frame
vectors: [`vectors/relayproto/`](vectors/relayproto/) (§16).

**v0.3.x changed this protocol incompatibly** (upstream findings #17, #18, #19 and the punch key
leak): the wire version is now **2** (`"SR" 0x02`), every UDP frame between node and relay carries
a counter and a session MAC in **both** directions, punch probes are authenticated, and frames that
fail authentication are dropped without an answer. Version-1 (v0.2.x) nodes and relays and
version-2 (v0.3.x) ones ignore each other's frames entirely (§13).

**v0.5.8 adds three frame types and a capability, all optional and negotiated** (upstream
findings #36, #38, #50, #58, #59, #95, #100, #102, #103, #126, W4, W6, W7, P3; `docs/relay.md`
"v0.5.8 additions"). Wire version, magic and every v0.5.7 frame are unchanged, and the v0.5.7
vectors of §16 still hold. A v0.5.8 relay serves v0.5.7 nodes and a v0.5.8 node works with a
v0.5.7 relay (§13); the one new requirement on an older peer is the TLS server name of §5.1,
which every v0.5.7 client already sends.

- **Capabilities** (§5.2, §5.4): `RelayRegister.caps` lists what the node understands,
  `RelayRegistered.caps` what the relay will use with the session. Only `bind-check` exists.
- **Bind check** (§3.13, §6.5): in a `bind-check` session the node sends **BindCheck**
  (`0x12`) instead of Bind, Keepalive and Echo, and the relay answers each with an
  authenticated **BindAck** (`0x13`) carrying a nonce and the node's mapping. The relay
  delivers over UDP only to an address that echoed its nonce. `RELAY_REQUIRE_BIND_CHECK=true`
  (off by default) gives sessions without the capability no UDP binding at all (§6.1).
- **Punch2** (`0x32`, §3.14, §10): node ↔ node probe carrying a per-pair tag and a timestamp
  instead of the sender's WireGuard key, sent only to peers whose map entry says v0.5.8 or
  later. PunchAck is unchanged; acks are paced.
- **Tickets per relay** (§5.3; `08` §6.2): a bundle may name its relay (`Tickets.relay`); the
  relay refuses a bundle naming another relay, and refuses (and drops) nodes whose certificate
  tranche it does not serve (`RelaySyncResponse.serves`, `08` §4.3).
- **Relay limits** (§5.1, §6.3, §7, §8.4, §9): the relay certificate is sent only to a client
  that names it by SNI; new connections are paced per source and per IPv6 /48 and the
  pre-handshake budget is also split per /48; Echo has a relay-wide budget; Status on the
  stream counts against the per-node Status budget; BindAck is paced per node; the cap day only
  moves forward; TCP keep-alive 45 s / 45 s / 4.
- **Client** (§11): registers each relay with that relay's bundle, re-registers only when the
  bundle says something new or is half used, at most once a minute per relay's `expires`;
  tries up to 4 addresses of a relay; trusts an EchoReply only from the relay's own address;
  uses a relay for a peer only if the relay serves the peer's tranche and the registered
  bundle names the peer; judges paths by traffic, passes a relay over only after three silent
  rounds, and copies datagrams of a relayed peer to a direct candidate now and then.

**v0.5.7 (historical)** changed no frame and nothing a relay does; its client (upstream commit
48d5d25, findings #34, #35) believes a NotRegistered/Denied only for a peer it just sent to
(§7.1), queues stream frames (§11.3), drops a registration on a failed stream write or a
BadSession and puts a stalled relay last (§11.7), passes a relay over for a peer it gave no
handshake (§11.8, changed again in v0.5.8), and builds direct candidates from usable map
endpoints (§11.1).

---

## 1. Overview (informative)

- A relay is an enrolled node of the built-in `relay` tranche. It has a node identity certificate
  `<name>.relay.<mesh_domain>` and is **not** a mesh peer (no mesh IP, no WireGuard peers).
- Each client keeps one **mutually authenticated TLS connection** to every relay in its network
  map. The first message on that connection is a JSON **registration** carrying the client's
  coordinator-signed **ticket bundle**; the relay answers with a **session id** and a **session
  MAC key**, and (v0.5.8) the capabilities it will use with the session.
- Data then flows either over **UDP** or, when UDP does not work, over the same **TLS stream**.
  Over UDP every frame in either direction (Bind, Keepalive, BindCheck, Data node → relay;
  Deliver, Status, BindAck relay → node) carries a per-session, per-direction **counter** and a
  **MAC** with the session key, checked against a sliding **replay window**. On the TLS stream
  frames carry neither: TLS already authenticates the hop.
- The relay forwards only **opaque** payloads on two channels: WireGuard datagrams (channel 1) and
  PQ PSK exchange messages (channel 2, framing in `06-pq-psk.md`). Both are also authenticated end
  to end.
- The relay answers unauthenticated **Echo** requests (STUN-like, padded so the reply is never
  larger than the request) so clients learn their public UDP mapping; a `bind-check` session
  learns it from the authenticated BindAck instead (v0.5.8). The relay enforces a **daily
  egress cap**, a **per-node share** of it and a **per-node rate**.
- Clients punch holes to each other with **Punch/Punch2/PunchAck** frames sent directly between
  nodes (never via the relay), MAC'd with a key derived from the two peers' WireGuard keys.

All relayproto UDP datagrams and stream frames start with the 3-byte magic `"SR" 0x02`, which
cannot be confused with a WireGuard message (first byte 1..4) or a PQ exchange frame (`"SQ"`), so
all three share one UDP socket (`core/relayproto/relayproto.go:16-18,41-45`, test
`TestDistinctFromOtherProtocols`). **New in v0.5.8:** frame types added after v0.5.7 are sent
only to a peer that said it understands them (a relay per session through `caps`, a node by
the client version in the map), and a receiver MUST ignore a frame type it does not know
(`relayproto.go:20-23`).

---

## 2. Constants

| Name | Value | Meaning | Source |
|---|---|---|---|
| `Magic` | `0x53 0x52 0x02` (`"SR"`, version 2) | starts every frame | `relayproto.go:45` |
| header length | 4 | magic (3) + type (1) | `relayproto.go:90` |
| `KeyLen` | 32 | WireGuard (X25519) public key | `relayproto.go:85` |
| `SessionLen` | 16 | session id | `relayproto.go:86` |
| `MACLen` | 16 | truncated HMAC-SHA-256 | `relayproto.go:87` |
| `TxIDLen` | 12 | echo/punch transaction id | `relayproto.go:88` |
| `CounterLen` | 8 | frame counter (uint64 BE) | `relayproto.go:89` |
| `NonceLen` | 8 | **new in v0.5.8:** bind nonce (BindCheck, BindAck) | `relayproto.go:243` |
| `PunchTagLen` / `PunchEpoch` / `PunchWindow` | 8 / 1 h / 2 min | **new in v0.5.8:** Punch2 tag size, how long a tag stays the same, how far a Punch2's time may be from the receiver's clock | `relayproto.go:592-599` |
| `echoPad` | 19 | zero bytes padding an Echo to the largest EchoReply | `relayproto.go:117` |
| `replayBits` | 1024 | replay window size (counters) | `relayproto.go:351` |
| `MaxPayload` | 1500 | max forwarded payload bytes | `relayproto.go:93` |
| `MaxStreamFrame` | 4096 | max stream frame read (after registration) | `relayproto.go:706` |
| stream frame written | 1..65535 bytes | **v0.5.8:** `AppendStream` refuses an empty or longer frame (§3.11) | `relayproto.go:708-722` |
| `TCPKeepAlive` | idle 45 s, interval 45 s, 4 probes | **new in v0.5.8:** set by the client on its relay connections and by the relay on accepted ones and on its coordinator connections | `relayproto.go:62-68` |
| `maxRegisterFrame` (relay) | 65535 | max registration message | `relay/engine/engine.go:52` |
| session MAC key length | 32 | random bytes | `engine.go:553,560`, `relaynet.go:582` |
| `BindFresh` (relay) | 60 s | a UDP binding is used this long after its last accepted Bind/Keepalive, or (bind-check) its last confirming BindCheck | `engine.go:43` |
| `handshakeTimeout` (relay) | 3 s | TCP accept → TLS handshake done | `engine.go:46` |
| `registerTimeout` (relay) | 5 s | handshake done → registration read and reply written | `engine.go:47` |
| `streamQueue` (relay) | 512 frames | per-connection delivery backlog | `engine.go:55` |
| `writeTimeout` (relay) | 10 s | per stream write | `engine.go:56` |
| `maxPreHandshake` / `maxPerSource` / `maxPerSite` (relay) | 256 / 8 / 32 | connections before the handshake completes: total / per source (IPv4 address or IPv6 /64) / per IPv6 /48 (**new in v0.5.8**); at the total one connection of the source holding the most gives way (§5.1) | `engine.go:62-69` |
| `acceptRate`/`acceptBurst`, `acceptSiteRate`/`acceptSiteBurst` (relay) | 4/s, 32; 16/s, 128 | **new in v0.5.8:** new TCP connections per source, and per IPv6 /48, before any TLS work | `engine.go:70-77` |
| `maxConns` / `maxConnsPerNode` (relay) | 4096 / 4 | connections with a verified node certificate: total / per node id | `engine.go:60-61` |
| `DefaultNodeShare` (relay) | 0.25 | part of the daily cap one node may use (env `RELAY_NODE_SHARE`) | `engine.go:80` |
| `DefaultNodeRate` (relay) | 12 500 000 B/s | egress one node may cause (100 Mbit/s); bucket `max(2 000 000, rate/4)` = 3 125 000 B | `engine.go:83-84,258` |
| `sourceRate`/`sourceBurst` (relay) | 20 000/s, 20 000 | UDP datagrams per source (IPv4 address or IPv6 /64), before any MAC | `engine.go:89` |
| `echoRate`/`echoBurst` (relay) | 10/s, 20 | Echo answers per source; since v0.5.8 also the own bucket of a fresh binding's address | `engine.go:90` |
| `echoAllRate`/`echoAllBurst` (relay) | 100/s, 200 | **new in v0.5.8:** Echo answers to all addresses that are not a fresh binding, together | `engine.go:91-94` |
| `statusRate`/`statusBurst` (relay) | 20/s, 20 | Status frames per node; since v0.5.8 UDP and stream together (up to v0.5.7 UDP only) | `engine.go:95-96` |
| `bindRate`/`bindBurst` (relay) | 2/s, 10 | **new in v0.5.8:** BindAck answers per node | `engine.go:97-99` |
| `maxLimited` (relay) | 65 536 | buckets per per-node limiter table (node rate, Status, BindAck) | `engine.go:102` |
| `srcBuckets` (relay) | 16 384 | **new in v0.5.8:** fixed size of each per-source table (connections, datagrams, Echo), indexed by a keyed hash; it cannot fill (§8.4) | `engine.go:103`, `limit.go:70-113` |
| relay maintenance tick | 5 s | sweep expired registrations + flush usage | `engine.go:473` |
| UDP receive buffer (relay) | 2048 bytes | longer datagrams are truncated (and then fail the MAC); the longest valid frame is 1577 | `engine.go:925` |
| `keepaliveEvery` (client) | 20 s | per relay: Bind + Echo, or (bind-check session) one BindCheck | `relaynet.go:39` |
| `udpFresh` (client) | 60 s | UDP path usable this long after an EchoReply or (v0.5.8) a BindAck | `relaynet.go:40` |
| `dialTimeout` (client) | 10 s | resolve+dial+TLS, shared by up to `maxDialAddrs` = 4 addresses (v0.5.8); also registration deadline | `relaynet.go:41-42` |
| reconnect backoff (client) | 2 s doubling to `maxBackoff` 60 s, reset to 2 s after a session that registered and lasted at least `minSession` = 1 min (v0.5.8; up to v0.5.7 any session that registered) | per relay object | `relaynet.go:43,80-83,443-469` |
| `minReregister` (client) | 1 min | **new in v0.5.8:** a registration is renewed for its `expires` no sooner than this after it was made | `relaynet.go:81,709-721` |
| `unreachableFor` (client) | 5 s | after a NotRegistered/Denied that the client applies for a dst (§7.1) | `relaynet.go:44` |
| `statusWindow` (client) | 10 s | a NotRegistered/Denied is applied only for a dst a frame went to through that relay this recently (§7.1; since v0.5.7) | `relaynet.go:48` |
| `maxTracked` (client) | 4096 | per relay: dsts marked unreachable, dsts remembered as sent to, and (v0.5.8) peers heard from (§7.1) | `relaynet.go:49` |
| `heardFor` (client) | 2 min | **new in v0.5.8:** how long a delivery from a peer, or a Status about it, is remembered for §11.8 | `relaynet.go:52` |
| `maxExhausted` (client) | 25 h | upper bound on a LimitReached exclusion | `relaynet.go:55` |
| `sendQueue` (client) | 256 frames | frames waiting for one TLS connection's writer; more are dropped (§11.3; since v0.5.7) | `relaynet.go:58` |
| `stallHold` / `maxStallHold` / `stallForget` (client) | 1 min / 15 min / 1 h | how long a relay whose stream timed out a write sorts after the others: first hold / longest hold / time without a timeout after which the hold starts over (§11.7; since v0.5.7) | `relaynet.go:62-64` |
| `maxRebinds` (client) | 3 | **new in v0.5.8:** extra BindChecks per 20 s beat after an unconfirming BindAck (§6.5) | `relaynet.go:68` |
| re-register lead (client) | 30 s | before `RelayRegistered.Expires`; since v0.5.8 also at half the registered bundle's life when a newer bundle waits (§11.2) | `relaynet.go:709-739` |
| re-register retry (client) | 5 s doubling to 60 s | after a failed re-registration, while the old one serves (up to v0.5.7: 5 s) | `relaynet.go:790` |
| stream write deadline (client), `writeTimeout` | 5 s | per frame written to the TLS stream, by the connection's writer (§11.3) | `relaynet.go:73,660` |
| `handshakeLive` (client) | 150 s | a WG handshake (v0.5.8: or any message) this recent = path works | `paths.go:22` |
| `tryDirectFor` (client) | 5 s | per direct candidate, only without traffic counters (§11.5) | `paths.go:23` |
| `tryRelayFor` (client) | 15 s | one round on a relay (§11.8) | `paths.go:24` |
| `maxDirectTries` / `maxProbeCands` (client) | 4 / 8 | candidates walked / punched towards per peer (8: new in v0.5.8) | `paths.go:25-26` |
| `punchHold` (client) | 15 s | relayed packets keep a fresh punched endpoint | `paths.go:27` |
| `relayAvoidFor` / `maxRelayAvoid` / `passOverAfter` (client) | 10 min / 1 h / 3 | how long a relay is passed over for one peer: first time / longest; silent rounds in a row before that happens (3: new in v0.5.8; v0.5.7: one round) (§11.8) | `paths.go:28-33` |
| `answerWait` / `idleAfter` / `trickle` (client) | 3 s / 12 s / 8 s | **new in v0.5.8:** traffic rules of §11.5 | `paths.go:35-46` |
| `triesDirect` / `triesProven` / `triesRelay` (client) | 1 / 2 / 3 | **new in v0.5.8:** unanswered handshake messages before an endpoint is given up (§11.5) | `paths.go:47-51` |
| `quietProven` / `quietOther` (client) | 20 s / 13 s | **new in v0.5.8:** unanswered sends in a session before an endpoint is given up (§11.5) | `paths.go:52-59` |
| `probeSteps` / `probeBusy` (client) | 30 s, 1, 2, 5 min / 1 min | **new in v0.5.8:** waits between punch rounds (and copy tries) to a relayed peer; a peer with traffic through the relay is probed at least every minute (§10, §11.9) | `paths.go:69-75` |
| `copyFor` (client) | 1 s | **new in v0.5.8:** how long a relayed peer's datagrams are also sent to one direct candidate (§11.9) | `paths.go:916-920` |
| path loop (client) | 1 s while data passes, a peer is on trial or after a probe round; else 30 s (kernel datapath: 5 s); none without peers | v0.5.8 (up to v0.5.7: every 1 s) | `client/daemon/paths.go:15-54` |
| PunchAck pace (client) | 1/s burst 16 per peer; 2/s burst 16 per source (IPv4 address or IPv6 /64), at most 1024 sources | **new in v0.5.8** (§10) | `magicsock.go:18-25` |
| probe/echo bookkeeping expiry | 30 s (probes), 20 s (echoes) | | `magicsock.go:431`, `relaynet.go:906-910` |
| per-destination state pruning (client) | every 20 s, and when a table is full | since v0.5.7 (§7.1) | `relaynet.go:912-916,1079-1097` |

Default listen ports (relay): UDP `:41900`, TLS `:443` (`relay/cmd/relay/main.go:199-200`).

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

`IsFrame(b)` is true iff `len(b) > 4` and bytes 0..2 equal the magic (`relayproto.go:99-101`); a
4-byte frame (header only) is **not** a frame, and neither is any frame with version byte `0x01`
(v0.2.x).

### 3.1 Frame types

| Type | Name | Direction | Transport | Authenticated by |
|---|---|---|---|---|
| `0x01` | Echo | node → relay | UDP | nothing |
| `0x02` | EchoReply | relay → node | UDP | nothing (matched by txid) |
| `0x10` | Bind | node → relay | UDP | counter + session MAC |
| `0x11` | Keepalive | node → relay | UDP | counter + session MAC |
| `0x12` | BindCheck (**v0.5.8**, `bind-check` sessions only) | node → relay | UDP | counter + session MAC |
| `0x13` | BindAck (**v0.5.8**, `bind-check` sessions only) | relay → node | UDP only | counter + the receiving node's session MAC |
| `0x20` | Data | node → relay | UDP (session + counter + MAC) or TLS stream (none) | MAC on UDP; TLS on stream |
| `0x21` | Deliver | relay → node | UDP (counter + MAC) or TLS stream (none) | MAC with the **receiving** node's session key on UDP; TLS on stream |
| `0x22` | Status | relay → node | UDP (counter + MAC) or TLS stream (none) | as Deliver |
| `0x30` | Punch | node → node | UDP | punch MAC (§3.10) |
| `0x31` | PunchAck | node → node | UDP | punch MAC (§3.10) |
| `0x32` | Punch2 (**v0.5.8**, only to peers on v0.5.8 or later) | node → node | UDP | punch MAC (§3.14) |

Channels (Data/Deliver): `0x01` = WireGuard datagram, `0x02` = PQ exchange message
(`relayproto.go:71-74`). Any other channel value makes a Data frame malformed.

Status codes (`relayproto.go:77-82`): `1` LimitReached, `2` NotRegistered, `3` Denied,
`4` BadSession (semantics in §7).

### 3.2 Address encoding (`AddrPort`)

Used in EchoReply, PunchAck and (v0.5.8) BindAck (`relayproto.go:726-762`):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | family: `4` or `6` |
| 1 | 4 or 16 | address bytes |
| 5 or 17 | 2 | port (uint16 BE) |

Total 7 bytes (IPv4) or 19 bytes (IPv6). The writer MUST unmap IPv4-mapped IPv6 addresses
(`::ffff:a.b.c.d`) and encode them as family 4. Any family byte other than 4/6, or a short
buffer, is malformed. The EchoReply parser ignores trailing bytes after the address; the PunchAck
and BindAck parsers require the address to end exactly where the MAC begins.

### 3.3 MAC

`MAC(key, msg) = HMAC-SHA-256(key, msg)[0:16]` (`relayproto.go:163-167`). For a sealed frame,
`msg` is **every byte before the MAC**, including magic, type and counter. The MAC is appended as
the last 16 bytes. Verification MUST be constant-time (`hmac.Equal`, `relayproto.go:306-312`).
For node ↔ relay frames `key` is the 32-byte session MAC key from `RelayRegistered.key`; for
punch frames it is the pair's punch key (§3.10).

### 3.4 Echo (`0x01`) — exactly 35 bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 12 | txid (random) |
| 16 | 19 | zero padding (`echoPad`); the relay does not check the padding's content |

A relay MUST ignore an Echo whose length is not exactly 35 (`relayproto.go:120-138`). The padding
makes the Echo as large as the largest EchoReply, so a spoofed Echo cannot be amplified.

### 3.5 EchoReply (`0x02`) — 23 (IPv4) or 35 (IPv6) bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 12 | txid (copied from the Echo) |
| 16 | 7 / 19 | observed source `AddrPort` of the Echo, as the relay saw it (§3.2) |

Parser requires `len ≥ 16` and a valid address (`relayproto.go:141-148`). EchoReply has no MAC.

### 3.6 Bind (`0x10`) and Keepalive (`0x11`) — exactly 44 bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 16 | session id |
| 20 | 8 | counter (node → relay) |
| 28 | 16 | MAC over bytes 0..27 |

(`relayproto.go:201-215`.) The relay requires the length to be exactly 44 (`engine.go:999`).
Since v0.5.8 a relay ignores both in a `bind-check` session, and, with `RELAY_REQUIRE_BIND_CHECK`,
in every session; their counters are consumed all the same (§6.1).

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

`SessionOf` (`relayproto.go:289-303`) reads session id and counter of a UDP Bind/Keepalive/
BindCheck/Data of at least 44 bytes; `ParseData` (`relayproto.go:323-345`) rejects: wrong type; (UDP) body shorter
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

The client parser (`relayproto.go:427-441,509-524`) on UDP requires `len ≥ 4 + 8 + 16`, a valid
MAC, then body `≥ 33` and payload ≤ 1500; on the stream it requires body `≥ 33` and payload ≤ 1500.
It does **not** validate the channel; the daemon ignores channels other than 1/2
(`client/daemon/wiring.go:296-319`).

### 3.9 Status (`0x22`)

UDP form, exactly 69 bytes; stream form, exactly 45 bytes:

| Offset (UDP) | Offset (stream) | Size | Field |
|---|---|---|---|
| 4 | — | 8 | counter (relay → node) |
| 12 | 4 | 1 | code (1..4) |
| 13 | 5 | 32 | dst the refused Data frame was for |
| 45 | 37 | 8 | resume_at: uint64 BE Unix seconds; `0` = none |
| 53 | — | 16 | MAC over bytes 0..52 (receiving node's session key) |

(`relayproto.go:528-558`.) A parser MUST require the body (after counter and MAC on UDP) to be
exactly 41 bytes. The v0.5.8 parser treats a `resume_at` of 0 **or ≥ 2⁶²** as "none"
(`relayproto.go:554-556`).

### 3.10 Punch (`0x30`) — exactly 64 bytes; PunchAck (`0x31`) — 39 or 51 bytes

```
punch_key = HKDF-SHA256(ikm  = X25519(own WireGuard private key, peer WireGuard public key),
                        salt = min(WG_a, WG_b) ‖ max(WG_a, WG_b),   # the two public keys, bytewise order
                        info = "subspace-punch",                   # 14 bytes
                        L    = 32)
```

(`relayproto.go:641-663`.) Both peers derive the same key; `PunchKey` fails (and the peer is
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

(`relayproto.go:665-701`.) `ParsePunch` requires exactly 64 bytes; `ParsePunchAck` requires
`len ≥ 32` and the address to fill the space before the MAC exactly. A PunchAck names **no key**
(the prober knows whom it probed from the txid) and is never larger than the Punch. Compared with
v0.2.x, Punch gained the MAC and PunchAck lost the responder's key. PunchAck also answers Punch2
(§3.14), unchanged. Since v0.5.8 a node sends Punch only to peers not known to be on v0.5.8 or
later, and no longer answers a Punch from a peer known to be on v0.5.8 or later (§10).

### 3.11 TLS stream framing

On the TLS connection every message — the JSON registration, the JSON reply, and every relayproto
frame afterwards — is framed as:

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | length L (uint16 BE) of what follows |
| 2 | L | message |

(`relayproto.go:708-722`.) `L = 0` is invalid. Limits:

- registration request (node → relay): the relay accepts `1 ≤ L ≤ 65535` (`engine.go:52,764`);
- every later frame in **either direction**: `1 ≤ L ≤ 4096` (`MaxStreamFrame`). The relay
  (`engine.go:799-801,838-852`) and client (`relaynet.go:644-651,812-824`) treat a violation as
  fatal and close the connection. The client also reads the **registration reply** with the
  4096 limit (`relaynet.go:571-572`).

**Changed in v0.5.8: a frame too long for the framing is an error.** `AppendStream` refuses a
frame that is empty or longer than 65535 bytes (`ErrTooLong`, `relayproto.go:708-722`; vector
§16). A v0.5.8 client whose registration does not fit fails that attempt with `register:
<n>-byte registration: …` and closes the connection, and the relay object retries after its
back-off (`relaynet.go:563-566`); a v0.5.8 relay does not send a reply that does not fit
(`engine.go:777-792`). **Up to v0.5.7** the length was written as `uint16(len(b))` without a
check: a registration over 65535 bytes (roughly 1000 peers: each ticket dst costs about 63
bytes after double base64) silently produced a corrupt frame, and the relay read the rest as
further frames. Implementations MUST NOT send a frame of 0 or more than 65535 bytes. Since
v0.5.8 a node's registration names only the peers that relay serves (§5.3), which keeps it
smaller when relays serve parts of the mesh.

### 3.12 Counters and the replay window

Node ↔ relay UDP frames carry a **counter** (`u64` BE) per session and per direction
(`relayproto.go:150-160,396-406`):

- **node → relay** (Bind, Keepalive, BindCheck, Data): the client keeps one counter per
  registration, set to 0 when the registration is installed and incremented before each frame,
  so the first UDP frame of a registration carries 1 (normally the Bind or BindCheck sent right
  after registering). Bind/Keepalive/BindCheck and Data share it (`relaynet.go:623,831-889,
  1183-1196`).
- **relay → node** (Deliver, Status, BindAck over UDP): the relay keeps one counter per
  registration (`reg.tx`), incremented for each Deliver, Status or BindAck it sends to that node
  over UDP (`engine.go:221,1031-1033,1052-1054,1112-1113`); the first frame carries 1. A client
  checks BindAck counters in the same window as Deliver and Status (`relaynet.go:1021-1029`).

A receiver MUST verify the MAC **first** and only then pass the counter to a sliding window of
1024 (`Replay.Accept`, `relayproto.go:364-391`, modelled on RFC 6479 / WireGuard):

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
`relaynet.go:623,1036-1043`). Counter 0 and wrapped counters are never used (2⁶⁴ frames).

**The last counter (fixed in v0.5.4).** The window is defined for every counter from 1 to
2⁶⁴−1, and a receiver, relay or client, MUST treat the largest like any other: `accept(2⁶⁴−1)`
returns, accepts that counter once, and leaves every unseen counter within 1023 below it
acceptable once. An implementation that walks `(last, ctr]` with a 64-bit variable has to end
the walk on reaching `ctr`, not on passing it: nothing is greater than 2⁶⁴−1, and the variable
wraps to 0 instead (`relayproto.go:372-379`). Vector (upstream `TestReplayLastCounter`,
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
its only UDP-reading goroutine while holding the relay's lock (`engine.go:921-939,954-1063`
in v0.5.8, where the window is likewise consulted under the lock),
so it stops serving **every** node until it is restarted; such a client handles it in the
goroutine that reads the socket the frame arrived on, which on the userspace datapath is
the WireGuard socket (`magicsock.go:299-302`, `relaynet.go:930-966,1036-1043`), so the node
stops receiving until its daemon is restarted (upstream commit 03b1c92). Consequences for a
compatible implementation:

- A sender MUST number its frames as above (from 1, plus one per frame); it then never comes
  near 2⁶⁴−1. A sender that chose counters some other way, which the window would otherwise
  tolerate, MUST NOT send counter 2⁶⁴−1 to a relay or client older than v0.5.4.
- Nothing on the wire tells a peer on v0.5.4 or later from an older one here. An operator removes the
  exposure of a relay by upgrading that relay, and of a client (toward its relays) by
  upgrading that client; neither depends on the other side being upgraded.

### 3.13 BindCheck (`0x12`) — exactly 56 bytes; BindAck (`0x13`) — 44 or 56 bytes (new in v0.5.8)

Used only in a session that agreed on the `bind-check` capability (§5.2, §5.4); semantics in
§6.5. Source: `relayproto.go:217-268,478-507`.

BindCheck (node → relay, UDP), authenticated like Bind:

| Offset | Size | Field |
|---|---|---|
| 4 | 16 | session id |
| 20 | 8 | counter (node → relay; the counter Bind and Data use) |
| 28 | 8 | nonce: the one from the relay's last BindAck in this session; all zero before the first |
| 36 | 4 | zero padding (not checked by the relay) |
| 40 | 16 | MAC over bytes 0..39 with the session key |

`ParseBindCheck` requires type `0x12` and exactly 56 bytes. The padding makes a BindCheck as
large as the largest BindAck, so the relay never sends more toward an address it has not
confirmed than it received from it.

BindAck (relay → node, **UDP only**), authenticated like Deliver and Status:

| Offset | Size | Field |
|---|---|---|
| 4 | 8 | counter (relay → node; the counter Deliver and Status use) |
| 12 | 1 | flags: bit 0 (`0x01`, `BindConfirmed`) = the BindCheck this answers confirmed the binding; other bits 0 |
| 13 | 8 | nonce: fresh random, for the next BindCheck to echo |
| 21 | 7 / 19 | observed source `AddrPort` of the BindCheck, as the relay saw it (§3.2) |
| 28 / 40 | 16 | MAC over all preceding bytes with the **receiving** node's session key |

`ParseBindAck` requires type `0x13`, a key, a valid MAC, a body of at least 9 bytes, a valid
address and nothing after the address (44 bytes for IPv4, 56 for IPv6). The receiver checks
the counter in the replay window it uses for Deliver and Status. The observed address is the
node's public mapping as this relay sees it; unlike an EchoReply's, nobody but the relay can
make it up. A client ignores a BindAck that arrives on the TLS stream
(`relaynet.go:1021-1024`); the relay never sends one there.

### 3.14 Punch2 (`0x32`) — exactly 52 bytes (new in v0.5.8)

Node → node over UDP, MAC'd with the pair's `punch_key` (§3.10); answered with the unchanged
PunchAck. Source: `relayproto.go:569-638`.

```
epoch   = floor(unix_seconds / 3600)                                     # PunchEpochOf
tag     = HMAC-SHA256(punch_key, "subspace-punch-tag" ‖ u64be(epoch) ‖ sender WireGuard public key)[0:8]
```

(`"subspace-punch-tag"` is 18 ASCII bytes, no terminator.)

| Offset | Size | Field |
|---|---|---|
| 4 | 8 | tag of the sender for the current epoch |
| 12 | 8 | time: the sender's clock in Unix **milliseconds** (uint64 BE), strictly increasing per peer |
| 20 | 12 | txid (random) |
| 32 | 4 | zero padding (not checked) |
| 36 | 16 | MAC over bytes 0..35 with `punch_key` |

`ParsePunch2` requires type `0x32` and exactly 52 bytes; it returns tag, time and txid, and the
receiver then finds the peer by tag and checks the MAC with that pair's key (§10). Unlike Punch,
a Punch2 does not name the sender's static key on the networks it crosses, its tag changes every
hour, and a receiver answers each time value at most once per peer, within 2 minutes of its own
clock, so a captured probe draws at most one answer. Vectors in §16.

---

## 4. UDP vs stream: what may be sent where

| Frame | Over UDP | Over the TLS stream |
|---|---|---|
| Echo / EchoReply | yes | no (relay ignores non-Data on the stream) |
| Bind / Keepalive | yes | no |
| BindCheck / BindAck (v0.5.8) | yes, `bind-check` sessions only | no (a client ignores a BindAck on the stream) |
| Data | UDP form (§3.7) | stream form (§3.7) |
| Deliver | UDP form, to the dst's bound UDP address | stream form |
| Status | UDP form, to the source address of the refused datagram | stream form, for Data received on the stream |
| Punch / Punch2 / PunchAck | node ↔ node only | no |

A relay MUST ignore every node→relay stream frame that is not a well-formed stream-form Data
frame (`engine.go:806-812`), without closing the connection. A relay MUST silently ignore UDP
datagrams that are not frames, whose type it does not handle, or that fail authentication
(`engine.go:954-1063`). A client MUST drop UDP Deliver/Status/BindAck frames that fail the MAC
or the replay window (`relaynet.go:987-1043`), and (since v0.5.8) every datagram whose source
is inside the virtual prefix of §11.6 (`magicsock.go:199-215`).

---

## 5. TLS connection and registration

### 5.1 TLS

- Transport: TCP to the relay's `tls` endpoint (`api.RelayEndpoint{transport:"tls"}`).
- **TLS 1.3 only** on both sides (`engine.go:294`, `relaynet.go:515`).
- **Server name (changed in v0.5.8; finding #126).** The client MUST send the TLS SNI
  `api.Relay.identity` (`<name>.relay.<mesh_domain>`), as Go does from `ServerName`
  (`relaynet.go:524`). A v0.5.8 relay compares the SNI, lower-cased and without a trailing dot,
  with the DNS names of its own certificate, and if it is none of them (or absent) fails the
  handshake before it sends its certificate or its request for the client's, which names the
  mesh root (`engine.go:292-313`; test `TestCertificateOnlyByName`). The client sees a TLS alert. A
  v0.5.7 relay sent its certificate whatever the SNI. Every v0.5.7 client sends the SNI, so
  this changes nothing for them; a client that connects by address without SNI cannot use a
  v0.5.8 relay.
- Relay server certificate: its node identity certificate chain (leaf + relay-tranche
  intermediate). The client MUST verify it against the **pinned mesh root** (from enrollment) as
  the only root and MUST verify the DNS name equals `api.Relay.identity`. **New in v0.3.x:** the
  client then refuses the connection if the relay leaf's serial (lower-case hex, no leading
  zeros) is in the current map's `revoked_serials` (`relaynet.go:518-523`,
  `client/daemon/wiring.go:253-260`; test `TestRevokedRelayRefused`). Standard Go verification
  also requires the serverAuth EKU (see `01-pki.md`).
- Client certificate: the node identity certificate chain (leaf + tranche intermediate)
  (`client/daemon/wiring.go:261-269`). The relay MUST require it and verify it against its
  pinned root only (`tls.RequireAndVerifyClientCert`, `ClientCAs` = root; `engine.go:292-313`),
  which in Go also requires the clientAuth EKU. The relay then extracts the identity with `api.ParseIdentity`
  (subject `O=subspace node`, `serialNumber` = node id, `OU=owner=…`, `OU=tranche=…`;
  `core/api/api.go:573-589`). If that fails the relay closes the connection **without any
  reply** (`engine.go:749-757`).
- Revocation (**new in v0.3.x**): the relay refuses a registration whose client certificate serial
  is in the `revoked_serials` it got from the coordinator (`08` §4.3) with `certificate revoked`
  (§5.3 check 7), and drops live registrations whose serial becomes revoked (§5.5). It does not
  consult node status; beyond revocation it relies on ticket validity and the denylist (§5.3,
  `08` §6), and since v0.5.8 on the certificate's tranche id when the coordinator sent a
  `serves` list (§5.3 check 8). Any non-revoked node certificate chaining to the root (including
  another relay's) can open a connection; it can register only with tickets whose `src_node` is
  its own node id.
- **Connection budgets (relay, new in v0.3.x, upstream findings #18, #59, #102;**
  `engine.go:595-736`, tests `TestPreHandshakeBudget`, `TestConnectionBudgets`,
  `relay/engine/limits_test.go`):
  1. On TCP accept (`ServeTLS`, `engine.go:607-640`) the relay sets TCP keep-alive (45 s idle,
     45 s interval, 4 probes; v0.5.8) and the connection takes a slot of the
     **pre-handshake budget** (`preAcquire`, `engine.go:649-688`), in this order:
     - a source (the IPv4 address, or the IPv6 /64; IPv4-mapped addresses unmapped,
       `limit.go:127-136`) that already holds 8 slots, or (**v0.5.8**) an IPv6 /48 that already
       holds 32 (`aggregateKey`, `limit.go:138-149`; IPv4 has no such wider unit), gets none;
     - (**v0.5.8**) the source must then have a token in its **accept bucket** (4 per second,
       burst 32) and, for IPv6, its /48 in its own (16 per second, burst 128); these buckets
       are kept in the fixed hashed tables of §8.4;
     - when all 256 slots are held, one connection that holds a slot gives way: since v0.5.8
       the **oldest connection of the source that holds the most slots** (up to v0.5.7, since
       v0.5.6, the oldest of all, whatever its source; up to v0.5.5 the new connection was
       refused instead, and a host that kept 256 idle connects open locked every node out of
       registering, upstream commit 8f1c33a). Its slot goes to the new connection, so the
       total stays at 256. Someone who fills the budget therefore loses their own connections
       first, not a node's one handshake in flight.

     A connection refused by any of these is closed at once, without TLS. The connection that
     gives way sees its TCP connection closed before the TLS handshake completes, with no TLS
     alert and no reply; a client handles either like any failed connection attempt (§11.2).
     Nodes behind one NAT address share its burst of 32 new connections (and 8 open
     handshakes) when they all come back at once, for instance after the relay restarts;
     beyond it they are refused and come back after their back-off (2 s doubling, §11.2).
     (**v0.5.8:** an `Accept` error other than the listener being closed no longer ends the
     relay; it waits 5 ms doubling to 1 s and goes on, `engine.go:611-624`.)
  2. The TLS handshake must complete within **3 s** of the start of the connection's handler
     (`engine.go:742`); the pre-handshake slot is released when the handshake ends, successfully
     or not (once: a slot taken back in step 1 is not released again, `engine.go:690-711`). A
     slot is therefore held for about 3 s at most, and a connection that completes its
     handshake promptly is rarely the oldest.
  3. With a verified certificate and parsable identity the connection takes a slot of the **main
     budget**: at most 4096 in total and **4 per node id**. If either is full the relay closes the
     connection without any reply (`engine.go:758-762`). Four per node lets a client hold its old
     registration while it registers new tickets on a second connection (§11.2).
  4. From then the registration must be read and the reply written within **5 s**
     (`engine.go:763`).

  A relay MAY size these budgets differently. It SHOULD NOT refuse a new connection only
  because many unfinished handshakes are open, and it MUST keep allowing a node the
  concurrent connections of step 3.
- The client uses a 10 s context for DNS resolution + TCP connect + TLS handshake, then a separate
  10 s deadline for writing the registration and reading the reply (`relaynet.go:490,567`).
  **Since v0.5.8** it tries up to 4 of the addresses the `tls` host resolves to, in the order
  the resolver gives them, each with an equal share of what is left of the 10 s (up to v0.5.7
  only the first address; a relay with an IPv6 address first was out of reach from a network
  without IPv6), and sets the same TCP keep-alive as the relay (`relaynet.go:511-548`).

### 5.2 Registration request (node → relay)

Immediately after the handshake the client MUST send exactly one stream-framed (§3.11) JSON
object `api.RelayRegister` (`core/api/api.go:372-388`); `caps` is new in v0.5.8:

| JSON name | Type | Encoding | Required | Meaning |
|---|---|---|---|---|
| `tickets` | object | `SignedTickets` | yes | a bundle from the client's current network map, byte-for-byte: since v0.5.8 the map's `relay_tickets[<relay name>]` when the map has one for this relay, else `tickets` (§11.2) |
| `tickets.payload` | string | std base64 (padded) of the JSON `Tickets` bytes | yes | signed bytes |
| `tickets.sig` | string | std base64 of a 64-byte Ed25519 signature | yes | signature over the raw payload bytes |
| `caps` | array of string | omitempty | no (**v0.5.8**) | relay protocol capabilities the node understands. Defined: `"bind-check"` (§6.5). A v0.5.8 client always sends `["bind-check"]` (`relaynet.go:560`) |

The client MUST send the `payload` bytes exactly as received from the coordinator (the signature
covers those bytes, not a re-encoding). The relay parses with Go `encoding/json` (unknown fields
ignored; field names matched case-insensitively), so a v0.5.7 relay ignores `caps`, and a relay
MUST ignore a capability name it does not know.

If the relay cannot read this first frame (EOF, the 5 s deadline, `L = 0` or `L` > 65535), it
closes the connection **without a reply** (`engine.go:764-767`). Only the JSON parse failure of a
frame that was read gets the `malformed registration` reply (§5.3 check 0).

`Tickets` (the decoded payload, `core/api/api.go:337-346`):

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `src_node` | string | node id | the node the bundle was issued to |
| `src_key` | string | std base64 of 32 bytes | its WireGuard public key |
| `dsts` | array of string | std base64 of 32-byte keys; `[]` when empty | keys it may send to |
| `issued` | string | RFC 3339 (Go `time.Time`, UTC, nanoseconds) | not checked by relays |
| `expires` | string | RFC 3339 | end of validity (= map `lease_expires`) |
| `relay` | string, omitempty | node id | **new in v0.5.8:** the one relay this bundle is for; absent = any relay. Bundles in `NetMap.relay_tickets` carry it, `NetMap.tickets` does not (`08` §6.2) |

Example registration (inside the 2-byte length prefix; the keys inside the payload and the
signature are abbreviated, so this example does not verify):

```json
{"tickets":{"payload":"eyJzcmNfbm9kZSI6Im4xIiwic3JjX2tleSI6IkFBQUEuLi4iLCJkc3RzIjpbIkJCQkIuLi4iXSwiaXNzdWVkIjoiMjAyNi0xMS0yMFQwMzowMDowMFoiLCJleHBpcmVzIjoiMjAyNi0xMS0yMVQwMzowMDowMFoifQ==","sig":"q2Vm...64 bytes base64...=="},"caps":["bind-check"]}
```

(This payload is a legacy bundle without `relay`; a per-relay bundle adds
`"relay":"<relay node id>"` after `expires`, in that field order, `core/api/api.go:337-346`.)

### 5.3 Ticket validation (relay)

The relay MUST perform these checks, in this order, and refuse the registration at the first
failure with the given `error` string (`engine.go:524-591`; checks 3a and 8 are new in v0.5.8,
tests `TestTicketsNameTheRelay`, `relay/engine/serves_test.go`):

| # | Check | Error string |
|---|---|---|
| 0 | the request JSON parses | `malformed registration` (`engine.go:772-773`) |
| 1 | the relay has a ticket public key (from coordinator sync or its cache) | `relay has no ticket key yet` |
| 2 | `Ed25519.Verify(ticket_key, payload, sig)` succeeds **and** the payload parses as `Tickets` JSON; the ticket key must be exactly 32 bytes | `bad ticket signature` |
| 3 | `tickets.src_node == node id of the TLS client certificate` | `tickets are for another node` |
| 3a | `tickets.relay` is absent or empty, or equals the relay's own node id (the `serialNumber` of its own certificate's subject, `engine.go:182-198,532-546`) | `tickets are for another relay` |
| 4 | `now < tickets.expires` (relay clock) | `tickets expired` |
| 5 | `len(src_key) == 32` | `malformed tickets` |
| 6 | `src_key` is not on the denylist | `denied` |
| 7 | the client certificate's serial is not in `revoked_serials` (**new in v0.3.x**) | `certificate revoked` |
| 8 | the relay's `serves` list (from coordinator sync, `08` §4.3) is empty, or contains the tranche id of the TLS client certificate (its `OU=tranche=` value) | `this relay doesn't serve the node's tranche` |

Notes:
- The signature is plain Ed25519 over the raw `payload` bytes, with **no context prefix**
  (unlike the network map, which uses `"subspace-netmap-v1\x00"`; `server/ca/ca.go:565-575`,
  `core/api/api.go:140,234-252`).
- **What binds the ticket to the connection is only check 3** (`src_node` = certificate node
  id). The relay does not know node WireGuard keys; `src_key` is taken from the ticket and becomes
  the registration's key. `issued` is not checked. `dsts` entries that are not 32 bytes are
  silently skipped (`engine.go:554-558`).
- The relay keeps exactly one ticket key. A registration verified under an older key stays valid
  after the key changes until it expires (`engine.go:336-343`).
- The `enabled` flag is **not** checked at registration: a disabled relay still accepts
  registrations (and answers Echo) but refuses Data with `Denied` (§8.2, `08` §7).
- Check 3a (finding #103) makes a bundle made for one relay useless at another; a v0.5.7 relay
  ignores the unknown `relay` field and accepts any bundle. Check 8 is the relay enforcing the
  relay record's `serves` itself: up to v0.5.7 `serves` only kept the relay out of other
  tranches' maps, which did not stop a node that knew the relay's address (`08` §6.2). A
  relay whose own certificate yields no node id refuses every bundle that names a relay.
- Capabilities (v0.5.8, `engine.go:562-567`): the relay enables `bind-check` for the session iff
  the request's `caps` contains `"bind-check"`, whatever else it lists; this happens before
  checks 6–8 and is answered only on success.

### 5.4 Registration reply (relay → node)

The relay MUST answer with one stream-framed JSON `api.RelayRegistered` (`core/api/api.go:390-399`);
`caps` is new in v0.5.8:

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `session` | string / null | std base64 of 16 bytes | session id (`null` on error) |
| `key` | string / null | std base64 of 32 bytes | session MAC key (`null` on error) |
| `expires` | string | RFC 3339 | = `tickets.expires`; `"0001-01-01T00:00:00Z"` on error |
| `error` | string | omitempty | non-empty means refused |
| `caps` | array of string | omitempty | **v0.5.8:** the capabilities of the request's `caps` this relay uses with the session (only `"bind-check"` exists); absent = none, which is what a v0.5.7 relay answers |

Success example (v0.5.8 relay, request listed `bind-check`):

```json
{"session":"q83vEjRWeJCrze8SNFZ4kA==","key":"3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","expires":"2026-11-21T03:00:00Z","caps":["bind-check"]}
```

A client MUST use a capability only if the reply names it: a v0.5.8 client sets its session's
bind-check mode from the reply alone (`relaynet.go:626-628`), so against a v0.5.7 relay (no
`caps`) it sends Bind and Echo as before. A client MUST ignore a capability it did not ask for.

Refusal example (the relay then closes the connection, `engine.go:777-784`):

```json
{"session":null,"key":null,"expires":"0001-01-01T00:00:00Z","error":"certificate revoked"}
```

A client MUST treat a non-empty `error` as refusal, and MUST treat `session` ≠ 16 bytes or `key`
≠ 32 bytes as a malformed answer (`relaynet.go:579-584`). After a successful reply both sides
clear the deadline and the connection carries relayproto frames (§3.11) until either side closes
it. If writing the reply fails, the relay drops the new registration (`engine.go:785-792`).

The relay MUST NOT write any relayproto frame on the stream before the registration reply: the
client parses the first frame it reads as `RelayRegistered` JSON. (The v0.5.8 relay makes the registration
visible to forwarding before writing the reply, so Deliver frames for the new registration may be
queued meanwhile; its stream writer starts only after the reply is written, `engine.go:582-591,
785-795`.) The registration's UDP session is likewise live before the reply, so a Bind that
overtakes the reply is accepted.

### 5.5 Session id, key and lifetime

- The relay MUST generate the 16-byte session id and the 32-byte MAC key from a CSPRNG for every
  successful registration (`engine.go:559-560`). Both counters (§3.12) start fresh with it.
- A registration is keyed by `src_key`. **The newest registration for a key wins**: an existing
  registration for the same key is removed and its TLS connection closed (`engine.go:582-591`);
  its session id stops working at once (its UDP frames are then silently dropped, §6.1).
- A registration ends when: its TLS connection closes, with or without a TLS close_notify
  (`engine.go:796,829-834`; a client since v0.5.7 closes the socket without one in the cases of
  §11.2 and §11.7); its tickets expire (`now ≥ expires`; swept every 5 s, `engine.go:451-468`,
  and checked on every use, `engine.go:994,1092,1098`); it is superseded; its key becomes
  denylisted; its client certificate serial becomes revoked (new in v0.3.x); or (**new in
  v0.5.8**) the relay's `serves` list becomes non-empty without the certificate's tranche id
  (all three dropped at once on config apply, `engine.go:359-372`; tests
  `TestRevokedCertificates`, `relay/engine/serves_test.go`).
- The relay holds no state for a node after the registration ends, except per-node egress
  accounting (§9), which is kept per node id for the cap day.

---

## 6. UDP binding, Keepalive, BindCheck and Echo

### 6.1 Bind / Keepalive semantics (relay)

On a UDP Bind or Keepalive the relay (`engine.go:984-1012`):

1. requires the per-source datagram budget (§8.4), a known session id, the registration not
   expired, a valid MAC with that session's key, length exactly 44, and a counter the
   session's replay window accepts (§3.12); **otherwise it drops the datagram silently**
   (v0.2.x answered BadSession);
2. if the session is **not** a `bind-check` session, the relay does **not** run with
   `RELAY_REQUIRE_BIND_CHECK` (both conditions new in v0.5.8), and the counter is greater than
   that of the Bind/Keepalive/BindCheck handled last, sets the registration's UDP binding to the
   datagram's source address (IPv4-mapped addresses unmapped) and `lastSeen = now`. A delayed,
   reordered Bind from an old address cannot take the binding back. Otherwise the datagram does
   nothing more (its counter has been consumed).

Bind and Keepalive are **processed identically**; the distinction is advisory. A binding is
**fresh** while `now − lastSeen < 60 s` (`BindFresh`). The relay sends deliveries to a node's UDP
binding only while it is fresh (§8).

**`RELAY_REQUIRE_BIND_CHECK` (new in v0.5.8, off by default;** `relay/cmd/relay/main.go:217-222`,
`engine.go:119-127`**).** `true` (anything Go's `strconv.ParseBool` takes; another value stops
the relay at start) gives a session without `bind-check` no UDP binding at all: such a node is
still registered and served, its UDP Data is still accepted and its Echo still answered, but
every delivery to it goes on its TLS stream. Without it, such a session binds whatever source
address its Bind comes from, as before v0.5.8, which lets a node on a network without egress
filtering bind a spoofed address and have the relay send its deliveries there (finding #100).
Upstream's advice: turn it on once no node older than v0.5.8 is left. `relay install` writes it
commented out into `/etc/relay/relay.env` (`08` §9).

### 6.2 Client binding behaviour

- In a session without `bind-check` (a v0.5.7 relay, or a v0.5.7 client), a client MUST send
  **Bind** to the relay's UDP endpoint immediately after registering (and after every
  re-registration) and then every 20 s while registered (`relaynet.go:749,799,831-861,893-919`).
  In a `bind-check` session it sends **BindCheck** instead, at the same times (§6.5).
- **Interop note:** clients up to v0.5.8 never send `Keepalive` (`0x11`); they repeat `Bind` every
  20 s, each with the next counter. Relays MUST accept both. docs/relay.md says "Bind +
  Keepalive"; the client sends Bind only.
- Bind is sent from the socket whose NAT mapping should receive deliveries: the WireGuard socket
  on the userspace datapath; the relay manager's own ephemeral UDP socket on the kernel datapath
  (§11.6).

### 6.3 Echo / EchoReply

- A relay MUST answer a well-formed Echo (exactly 35 bytes) with an EchoReply carrying the same
  txid and the source address the Echo arrived from, sent to that address, **subject to rate
  limits** (`engine.go:961-983`; changed in v0.5.8, finding #59): the datagram first passes the
  per-source budget for all UDP frames (20 000/s, burst 20 000); then
  - if the source address and port are the UDP binding of a registration whose binding is fresh
    (§6.1), that registration's own Echo bucket (10/s, burst 20);
  - otherwise the per-source Echo bucket (10/s, burst 20) **and** a relay-wide Echo budget
    (100/s, burst 200) for all such answers together.

  Beyond any of them it is dropped silently. Since v0.5.8 the per-source buckets live in fixed
  hashed tables (§8.4), so sources that hash alike share a bucket, and a flood of made-up
  sources can empty the relay-wide budget; a bound node keeps its answers because only its
  authenticated frames set its binding. Echo needs no registration, works while the relay is
  disabled, and is **not** counted against the cap (test `TestEcho`).
- A client sends an Echo with a fresh random txid to each relay's UDP endpoint every 20 s and
  right after registering, **whether or not it is registered** (as soon as the UDP endpoint
  resolved), except (**v0.5.8**) while it holds a `bind-check` session with that relay, when the
  BindCheck/BindAck exchange replaces it (`relaynet.go:831-861,893-919`). It remembers
  `(txid → relay, send time)`; entries older than 20 s are discarded on the next tick
  (`relaynet.go:906-910`).
- On an EchoReply matching an outstanding txid the client records: `udpOK = now`,
  `rtt = now − sent`, `mapped = observed address` (`relaynet.go:930-966`). **Since v0.5.8** it
  does so only if the reply's source (compared unmapped) is the UDP address the Echo went to,
  and not at all while it holds a `bind-check` session with that relay (finding #36); a reply
  that fails the first condition leaves the txid outstanding. Up to v0.5.7 EchoReplies were
  matched by txid only, from any source. They are never authenticated.
- **Since v0.5.8** the client sends to one UDP address of the relay per connection: after the
  TLS connection is up it picks, among the addresses the `udp` host resolves to, the TLS peer's
  own address if listed, else the first of the same family, else the first (`pickUDP`,
  `relaynet.go:547-549,592-606`); a change of that address forgets what was learned about the
  old one (`udpOK`, mapping, RTT). Before the first connection the first resolved address is
  used. Up to v0.5.7: always the first resolved address.

### 6.4 NAT classification (client)

`Manager.Mapped()` (`relaynet.go:1312-1353`): over all relays that have reported a mapping, collect
the distinct mapped `AddrPort`s and the relays' UDP host IPs. Result:

| Condition (in order) | `nat` |
|---|---|
| fewer than 2 distinct relay host IPs, or fewer than 2 relays with a mapping | `unknown` |
| exactly one distinct mapping | `endpoint-independent` |
| otherwise (mappings differ in address or port) | `symmetric` |

The mappings and classification are reported to the coordinator in `SyncRequest.mapped` and
`SyncRequest.nat` **only on the userspace datapath** (`client/daemon/sync.go:168-170`); on the
kernel datapath the echo socket is not the WireGuard socket, so both fields are omitted. v0.5.8
never reports `none`. A relay's mapping comes from its EchoReplies or (**v0.5.8**, `bind-check`
session) its BindAcks (§6.5); once learned it is kept until the relay object is replaced (the
relay's name, identity or endpoints change, or it leaves the map; §11.2) or (v0.5.8) the client
switches to another UDP address of the relay (§6.3). **New in v0.3.x (coordinator):** the
coordinator offers a node's reported mappings to its peers as direct candidates when the node
reports `nat = endpoint-independent` (`04-netmap-and-policy.md`; `server/coord/netmap.go:354-380`,
`server/coord/coord.go:139-159`). Since v0.5.7 it first drops a reported mapping that has an IPv6
zone or lies inside the deployment's `mesh_cidr` (`04` §6.1); **since v0.5.8** it also drops an
IPv4 mapping that is not on the address the node's syncs come from, because an EchoReply is not
authenticated (finding #36).

### 6.5 Bind check (`bind-check` sessions, new in v0.5.8)

(`engine.go:1013-1039`, `relaynet.go:825-889,1021-1029`; `relay/engine/bindcheck_test.go`,
`client/relaynet/register_test.go`; findings #100, #36.) A session is a `bind-check` session iff
the registration request listed `"bind-check"` in `caps` and the reply names it (§5.2, §5.4). In
such a session:

**Relay**, on a UDP BindCheck (after the per-source budget, a known session, the registration not
expired, a valid MAC and exactly 56 bytes):

1. The counter must be accepted by the replay window, the session must be a `bind-check`
   session, the counter must be greater than that of the Bind/Keepalive/BindCheck handled last,
   and the node's BindAck bucket (2/s, burst 10, per node id) must have a token; otherwise
   nothing more happens (no answer; the counter has been consumed if the window took it).
2. If the datagram's source equals `pendAddr` (the address the session's last BindAck went to)
   and its nonce equals `pendNonce` (the nonce in that BindAck) and the nonce is not all zero,
   the binding is **confirmed**: the source becomes the registration's UDP binding and
   `lastSeen = now`, and the answer's flags are `0x01`; else flags are `0x00` and the binding
   is left as it was (in particular a fresh binding to another address stays in use until it
   goes stale).
3. `pendAddr = source`, `pendNonce` = 8 fresh random bytes, and the relay sends
   `BindAck(counter = next relay→node counter, flags, pendNonce, observed = source)` to the
   source, MAC'd with the session key.

So deliveries go over UDP to an address only after a BindCheck from that address echoed the
nonce the relay last sent there, and only while that keeps happening within 60 s (`BindFresh`);
until then they go to the last confirmed address while it is fresh, else on the TLS stream
(§8.2). In a `bind-check` session Bind and Keepalive change nothing (§6.1), and a BindCheck in a
session without the capability is dropped. A relay MUST NOT send a BindAck on the stream or in a
session without the capability.

**Client** (v0.5.8):

- Every 20 s beat, and right after registering (also after each re-registration), it sends one
  BindCheck with the next counter and the nonce of the last BindAck of this session (all zero
  before the first) instead of Bind and Echo (`udpTick`, `relaynet.go:831-861`).
- On a BindAck from the relay's UDP address with a valid MAC under the current session key and
  a counter its window accepts, it stores the nonce, sets `udpOK = now`, `mapped = observed`,
  and `rtt = now − time the last BindCheck went out` (`bindAck`, `relaynet.go:868-889`). If the
  flags lack `0x01` it sends the next BindCheck at once, with the new nonce and the next
  counter, at most 3 times per beat (`maxRebinds`).
- The first exchange of a session therefore takes two round trips (the all-zero nonce never
  confirms); a node that moves to another address, or loses a BindAck, is confirmed again one
  round trip later. One BindCheck and one BindAck per beat replace Bind, Echo and EchoReply.

A from-scratch relay that does not implement the capability MUST leave `caps` out of its reply
(or omit `"bind-check"`); a client then uses Bind and Echo. A from-scratch client that does not
implement it MUST NOT list it; it then depends on the relay not running with
`RELAY_REQUIRE_BIND_CHECK` to get UDP deliveries.

---

## 7. Status codes

| Code | Name | Sent by relay when | resume_at | Client reaction (`relaynet.go:1010-1077`) |
|---|---|---|---|---|
| 1 | LimitReached | forwarding would exceed the daily cap (or cap = 0), or the sending node's daily share of it (§9) | next cap-day boundary | mark relay exhausted until `min(resume_at, now + 25 h)`; excluded from `Usable` |
| 2 | NotRegistered | dst has no live registration on this relay | 0 | mark dst unreachable via this relay for **5 s**; since v0.5.7 only if dst is a current peer and a frame for it went to this relay in the last 10 s (§7.1), else ignored; since v0.5.8 an applied one also counts as the relay answering for dst (§11.8) |
| 3 | Denied | relay disabled; src or dst denylisted; dst ∉ sender's ticket `dsts` | 0 | as NotRegistered |
| 4 | BadSession | an authenticated Data frame whose registration was superseded or expired by the time it is forwarded | 0 | clear `udpOK`; since v0.5.7 drop the registration at once (the relay is not usable until the client has registered again) and close the connection's socket (§7.1). Up to v0.5.6: close the TLS connection, the registration staying listed until the reader ended |

The `dst` field is always the refused Data frame's dst. Statuses are sent **only in answer to an
authenticated Data frame** (UDP frames that passed MAC and replay checks, or stream Data). A relay
MUST NOT answer a frame that fails authentication (unknown session, bad MAC, replayed or
too-old counter, wrong length, expired registration) — v0.2.x answered those with BadSession to an
unauthenticated source; v0.3.x drops them silently (`engine.go:984-996`; test `TestBadSession`).
Over UDP, BadSession can therefore only arise from a race (the registration superseded or expired
between authentication and forwarding); on the stream it arises for Data still arriving on a
superseded connection.

A relay MUST NOT send a Status on success, for malformed frames (after authentication), for
frames dropped by the per-node rate limit (§8.4), for queue-full drops, or for Echo. UDP Status
frames go to the source address of the refused datagram, are MAC'd with the **sender's** session
key and carry the relay's next relay→node counter for that registration. Status frames are
limited to 20/s (burst 20) per node, and a Status over that budget is not sent (on UDP its
counter is not consumed) (`engine.go:1050-1061`). Stream Status frames go on the connection that
carried the refused Data; **since v0.5.8** they take their token from the same per-node bucket
as UDP ones (`engine.go:813-825`; finding #95). Up to v0.5.7 every refused stream Data frame got
a Status, unlimited and outside every count the relay keeps. A client believes one Status for
seconds (§7.1), so nothing it needs is lost.

A client matches a UDP Deliver/Status (v0.5.8: and BindAck) to a relay by comparing the datagram's source with each
relay's resolved UDP address (IPv4-mapped unmapped) and ignores it if none matches
(`relaynet.go:959-980`); it then requires a valid MAC under that relay's **current** session key
and a counter its replay window accepts (`relaynet.go:987-1043`; test
`TestSpoofedRelayFramesDropped`). A relay MUST therefore send every UDP Deliver, Status, BindAck
and EchoReply **from the address and port of its advertised `udp` endpoint** (the v0.5.8 relay
writes everything through its single listening socket, `engine.go:941-952`). Since v0.5.8 a
client also drops an EchoReply from another address (§6.3). **Interop note:** the relay binds the
wildcard address (`:41900`) by default; on a multihomed host the kernel may pick a different
source address for replies than the one the `udp` endpoint resolves to; clients then silently
drop every UDP Deliver and Status while their Binds keep the relay's binding fresh, so traffic
relayed to them is lost. (A v0.5.8 client in a `bind-check` session also drops the BindAcks, so
its binding is never confirmed and deliveries stay on the stream; since v0.5.8 it also drops the
EchoReplies, so it never considers UDP fresh and sends over the stream too.) Operators SHOULD
bind the advertised address (`--udp ADDR:PORT`).

**Interop note:** a client since v0.5.7 reacts to **any** authenticated BadSession (UDP or
stream), whatever its `dst`, by dropping its registration and closing its connection; it
reconnects after its per-relay back-off, which is reset to 2 s after a session that registered
(v0.5.8: and lasted at least a minute, §11.2).

**Interop note:** a LimitReached whose `resume_at` is 0 (or ≥ 2⁶²) sets the exhaustion time to
"none", so it excludes the relay for no time at all (`relaynet.go:1050-1054`). Relays MUST send the
next day boundary.

### 7.1 What a client believes of a Status (since v0.5.7)

(`handleFrame`, `relaynet.go:1010-1030`; `status`, `relaynet.go:1045-1077`; `prune` and `sent`,
`relaynet.go:1079-1110`; `Send`, `relaynet.go:1191-1193`; test `TestStatusFloodBounded`,
`client/relaynet/frames_test.go:84-128`; upstream finding #34.)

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

Then `dst` is marked unreachable through this relay for 5 s (`unreachableFor`), as before, and
(**v0.5.8**) the relay is noted as having answered for `dst` (`heard`, kept 2 min, at most 4096
peers per relay), which §11.8 counts as the relay working for that peer. The same clean-up runs
for every relay every 20 s, with the keepalive tick.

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
  frame's `dst` (§7), and SHOULD send it at once. A client since v0.5.7 ignores one that names a
  key it did not just send to, or that arrives more than 10 s after its last frame for that
  key. A relay built to §8.2 already does this.
- A Status that such a client ignores changes nothing for it; the destination stays usable
  through the relay, and what moves the peer elsewhere is then the lack of answers (§11.8).
- A v0.5.8 relay sends at most 20 Status frames a second per node, UDP and stream together;
  further refusals in that second go unanswered. A client MUST NOT depend on a Status for every
  refused frame.

---

## 8. Forwarding

### 8.1 Accepting Data

- **UDP Data** (`engine.go:984-996,1040-1061`): the relay MUST first pass the datagram through
  the per-source budget (§8.4), then authenticate it (session known, registration not expired,
  MAC valid) and parse it (§3.7), then check the counter against the window; any failure →
  silently dropped. (v0.5.8 parses before the window, so a malformed frame no longer consumes
  its counter; the order is not observable to a sender that numbers its frames as §3.12 says.) The source address of a Data datagram is **not**
  checked against, and does not update, the binding.
- **Stream Data** (`engine.go:797-826`): parsed in stream form; malformed → ignored. The sender is
  the registration of that connection.

### 8.2 Decision order (`planLocked`, `engine.go:1086-1121`)

For a Data frame from registration `src` to key `dst`, the relay MUST evaluate, under one lock
(since v0.5.8 the frame is built and its MAC computed after the lock is released,
`deliver`, `engine.go:1122-1149`; what is decided and charged is the same):

1. `src` is no longer the current registration for its key, or `now ≥ src.expires` →
   **BadSession**.
2. relay not enabled, **or** `src.key` denylisted, **or** `dst` denylisted, **or** `dst` ∉
   `src`'s ticket `dsts` → **Denied**. (Only the **sender's** tickets are consulted; the
   destination's tickets need not list the sender. Coordinator tickets include reply-only peers
   for that reason.)
3. no registration for `dst`, or it has expired → **NotRegistered**.
4. If `dst` has a valid UDP binding and `now − dst.lastSeen < 60 s` (in a `bind-check` session
   the binding is the last confirmed address, §6.5; with `RELAY_REQUIRE_BIND_CHECK` a session
   without the capability has none): build the UDP Deliver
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
its current peers (**new in v0.3.x**, upstream finding #19; `relaynet.go:1006-1009`,
`client/daemon/wiring.go:271-273`; test `TestUnknownSourceDropped`).

### 8.4 Rate limits (relay, new in v0.3.x)

Per frame, `takeLocked` (`engine.go:1154-1172`) applies, in this order:

1. **Per-node rate:** a token bucket per sending node id, refilled at `NodeRate` bytes/s
   (default 12 500 000) with capacity `max(2 000 000, NodeRate/4)` (default 3 125 000). A frame
   whose size exceeds the tokens left is **dropped silently** (no Status, nothing counted), like
   congestion. `NodeRate` is not configurable from the command line or environment in v0.5.8.
2. **Per-node share:** if `NodeShare < 1`, a node's bytes today plus this frame may not exceed
   `floor(cap × NodeShare)`; otherwise → **LimitReached**, and `cap_reached_total` is incremented.
   `NodeShare` comes from `RELAY_NODE_SHARE` (default `25%`, §9). Per-node byte counts are kept in
   memory per node id, reset at the cap-day boundary and lost on restart.
3. **Daily cap** (§9) → **LimitReached**.

Other limits: per source address (IPv4 address or IPv6 /64), all UDP datagrams 20 000/s (burst
20 000) before any MAC is computed; Echo (§6.3); Status 20/s (burst 20) per node, UDP and stream
together (v0.5.8); BindAck 2/s (burst 10) per node (v0.5.8, §6.5); connection budgets and
accept pacing (§5.1); the 512-frame per-stream queue; the 10 s stream write timeout (a stalled
reader's connection is closed, `engine.go:892-905`); frame size limits.

Limiter tables (changed in v0.5.8, finding #59; `limit.go:10-149`):

- **Per node id** (node rate, Status, BindAck): at most 65 536 keys each; a new key arriving when
  the table is full (after pruning buckets that have refilled, at most once a second) is refused
  (`limit.go:33-60`). Node ids come from verified certificates, so outsiders cannot fill them.
- **Per source** (accepted connections per source and per /48, UDP datagrams per source, Echo
  per source): since v0.5.8 a fixed table of 16 384 buckets each, the bucket chosen by a keyed
  hash (`maphash`, random seed per process) of the 16-byte form of the source key. The table
  cannot fill and costs the same under a flood; sources that hash alike share a bucket. Up to
  v0.5.7 these were bounded maps of 65 536 keys that refused new sources once full, so a flood
  of made-up sources could shut out real ones.

---

## 9. Daily egress cap and per-node share (relay)

Source: `relay/engine/usage.go`, `engine.go:267-279,430-489,1151-1179`.

- **Configuration:** `RELAY_DAILY_CAP` (default `1GB`), `RELAY_NODE_SHARE` (**new**, default
  `25%`) and `RELAY_DAY_UTC_OFFSET` (default `+09:00`), parsed at start
  (`relay/cmd/relay/main.go:204-216`); `RELAY_REQUIRE_BIND_CHECK` (v0.5.8) is §6.1.
  - Cap grammar: trim, upper-case; optional suffix `TB`(10¹²) `GB`(10⁹) `MB`(10⁶) `KB`(10³) `B`(1)
    (decimal units); the number is a base-10 unsigned integer or a non-negative float (result
    truncated); spaces between number and unit allowed (`"2 kb"` = 2000). `0` refuses all
    relaying. Overflow (> about 1.8×10¹⁹) is an error (`usage.go:18-44`).
  - Share grammar (`main.go:518-529`): trim; a number with an optional `%` suffix (`25%` = 0.25,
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
  refused at `2026-11-20T10:00Z` → `resume_at = 2026-11-20T15:00:00Z`; test `TestCap`), or
  (v0.5.8) the end of the counter's day if that is later (clock behind, below), and
  increments `cap_reached_total` by one **per refused frame** (cap or share; test
  `TestNodeShare`).
- **Day boundary:** the cap day is the calendar date (`YYYY-MM-DD`) of `now` in the fixed offset.
  When the clock has passed the end of the stored day (checked on every charge, flush, snapshot
  and sync request), the counter and all per-node counts reset to 0 and the day becomes today's
  (cap_reached_total is cumulative and never resets) (`usage.go:100-154`, `engine.go:267-279`).
  **Since v0.5.8 the day only moves forward** (finding #126): while the clock is *before* the
  stored day (a clock stepped back across midnight, a wrong clock at a restart), bytes keep
  counting against the stored day, the relay logs once `the clock is before the cap day; …`, and
  the counter resets only when the clock has passed the stored day's end. Up to v0.5.7 any
  different date reset the counter, so a clock going back and forth across midnight gave a
  fresh cap each time. A stored day that does not parse as a date is replaced at once.
- **Warning (informative):** a log line once per day when bytes reach 80 % of the cap.
- **Persistence:** `usage.json` = `{"day","bytes","cap_reached_total"}` in the state directory,
  written atomically (temp file, fsync, rename, directory fsync) **every 5 s if changed** and on
  shutdown; loaded at start, so a restart within the same day resumes the counter (test
  `TestUsagePersistsAcrossRestart`). Up to 5 s of counting can be lost on a crash. Per-node counts
  are not persisted.
- The usage is reported to the coordinator with every relay sync (`08` §4).

---

## 10. Hole punching (node ↔ node)

Source: `client/relaynet/magicsock.go`, `client/relaynet/paths.go:1098-1145`,
`client/daemon/paths.go:255-268`, `client/daemon/apply.go:329-337`; tests
`client/relaynet/{magicsock,punch2}_test.go`.

- Only the **userspace datapath** punches: its WireGuard socket is wrapped by `relaynet.Sock`,
  which demultiplexes relayproto frames (magic) from WireGuard and answers probes. **New in
  v0.3.x:** a Linux node with no public address on any interface uses the userspace datapath by
  default so that it can punch (`client/daemon/daemon.go:1562-1579`; `-kernel` overrides; see
  `05-datapath.md`).
- Every control frame's source address is **unmapped** (`::ffff:a.b.c.d` → `a.b.c.d`) before it is
  used (`magicsock.go:225-228`). This fixes the v0.2.1 hazard "IPv4 hole punching doesn't complete
  on the userspace datapath" (upstream commit fd38d8d; test `TestPunchConfirmsOnDualStackSocket`).
  **Since v0.5.8** a datagram whose source is in the virtual prefix `fd73:7562:7370::/48` (§11.6)
  is dropped before anything else (`magicsock.go:199-215`): only relay deliveries may carry such
  a source.
- **Which form to send (new in v0.5.8).** A node sends **Punch2** (§3.14) to a peer whose map
  entry's `client_version` parses as a release and is v0.5.8 or later (`peerSince`,
  `client/daemon/apply.go:100-105,334-337`), and **Punch** (§3.10) to every other peer, which
  includes a reply-only peer whose entry was trimmed and carries no version (`04` §5.2).
- **Responder, Punch:** a node receiving a well-formed Punch (exactly 64 bytes) MUST answer only
  if `from` is one of its **current peers** and the MAC verifies under `punch_key(own key, from)`;
  **since v0.5.8** it also does not answer if that peer is known to be on v0.5.8 or later (such a
  peer sends Punch2, so a Punch naming it is a copy of an old probe, which stays valid for as long
  as the keys do) (`magicsock.go:230-243`).
- **Responder, Punch2 (v0.5.8):** a node receiving a well-formed Punch2 (exactly 52 bytes) finds
  the current peer whose tag for the current epoch, the one before or the one after equals the
  probe's tag (the table of tags is rebuilt when the peer set or the epoch changes), checks the
  MAC with that pair's `punch_key`, requires `|time − own clock in ms| ≤ 120 000`, and requires
  the time value to be new for that peer (a 1024-wide replay window per peer, as §3.12, over the
  millisecond values; the table is cleared when it holds 4096 peers)
  (`magicsock.go:244-277,352-385`). It answers Punch2 from any current peer, whatever its version.
- **The answer** to either is `PunchAck(txid = the probe's txid, observed = the probe's unmapped
  source)` MAC'd with the pair's key, sent to that source; since v0.5.8 within a pace of 1 per
  second (burst 16) per peer and 2 per second (burst 16) per source address (IPv4 address or
  IPv6 /64; at most 1024 sources tracked, those whose bucket has refilled making room)
  (`ack`, `magicsock.go:306-350`). Beyond the pace there is no answer. If the responder has that
  peer in relay mode, an answered probe also starts its own round schedule toward the peer
  over, and brings its next round forward to now if it was more than 30 s away (`probed`,
  `paths.go:1098-1112`). Anything else gets **no answer**
  (test `TestPunchAuthenticated`), so a scanner learns nothing, not even the node's WireGuard
  key.
- **Prober** (`Probe`, `magicsock.go:424-468`): for each relayed peer whose next round is due
  (`ProbeTargets`, `paths.go:1114-1145`) the node sends one probe with a fresh random txid,
  MAC'd with the pair's punch key, from its WireGuard socket to each of the peer's **probe
  candidates** (up to 8 since v0.5.8; up to 4 before; §11.1). Punch2 probes carry the node's tag
  for the current epoch and a time of `max(now in ms, last time sent to that peer + 1)`, plus the
  candidate's index, so every probe to a peer carries a later time than the one before.
  Outstanding probes older than 30 s are forgotten. **Round schedule (changed in v0.5.8, W6):**
  a peer's rounds come 30 s, 1 min, 2 min, then every 5 min apart while nothing is confirmed (each
  wait 1 s short, since the caller polls), and at least once a minute while WireGuard datagrams
  for it went through a relay in the last minute; the schedule starts over when the peer leaves
  relay mode, its candidates change, the network changes or the machine wakes (`Kick`), or a
  valid probe arrives from it. Peers in another mode get no probes. Up to v0.5.7: a round every
  30 s for every relayed peer, checked every 1 s.
- **Confirmation:** a PunchAck counts only if its txid matches an outstanding probe, its
  (unmapped) source address equals the address probed, and its MAC verifies under the probed
  peer's punch key (`magicsock.go:278-298`; test `TestForgedPunchAckIgnored`). Then the probe is
  forgotten and the candidate is recorded as **confirmed** for that peer (only if the peer is
  still in relay mode). The `observed` field of PunchAck is not used by v0.5.8.
- Kernel-datapath nodes neither send nor answer probes (the kernel owns their WireGuard socket
  and drops non-WireGuard datagrams); since v0.5.8 they look for a direct path by resting an idle
  peer's endpoint on a candidate now and then instead (§11.9). Nodes older than v0.2.0 do not
  answer Punch either; v0.2.x nodes speak relayproto version 1 and neither side answers the
  other's probes (§13). A node before v0.5.8 drops a Punch2 unanswered (to it an unknown control
  type), which is why Punch2 goes only to peers known to be newer.

**Interop note (mixed versions).** Between a v0.5.8 node and a v0.5.7 peer both sides use Punch
and PunchAck, as before; the v0.5.8 side paces its answers (above). Between two v0.5.8 nodes both
use Punch2. A v0.5.8 node whose map shows a peer as v0.5.8 but that is in fact older (a stale
map entry) gets no answers until the map catches up, and also does not answer that peer's Punch;
WireGuard roaming still finds the direct path from the other side's traffic (§11.9). Punch2's
2-minute window needs clocks within 2 minutes of each other, as the PQ exchange does.

---

## 11. Client path selection

Everything in this section is local to the client: a relay sees only which frames arrive, and a
peer only which path its packets take. It is specified because relay behaviour (freshness
windows, Status codes, budgets) assumes a client that behaves like this, and because a client
that behaves very differently can cost a relay or a peer more than it should. **v0.5.8 changed
most of it** (findings #36, #38, #103, P3, W1, W6, W7); a client that keeps the v0.5.7 rules
still interoperates (§13).

### 11.1 Inputs

From each network map (`applyLocked`, `client/daemon/apply.go:208-386`):

- per peer, the **usable endpoints**: the peer's `endpoints` after the client's own filter
  (`usableEndpoints`, `client/daemon/daemon.go:771-794`; since v0.5.7), which leaves out an
  entry that is invalid, has an IPv6 zone or port 0, or whose address is unspecified,
  multicast, loopback, link-local or inside one of the map's `mesh_ranges`, unmaps
  IPv4-mapped addresses and drops duplicates (`04-netmap-and-policy.md` §12.5). A reply-only peer
  whose entry carries no endpoints (v0.5.8 coordinators, `04` §5.2) has none: its endpoint is the
  relay path until its own handshake shows where it is (`client/daemon/apply.go:329-337`).
- **Candidates (changed in v0.5.8;** `SetPeers`, `arrangeLocked`, `arrange`, `cut`,
  `paths.go:283-302,355-470`**).** The usable endpoints, de-duplicated, are put in order of use
  from this node's place in the network (`Local`: its interface subnets, `localPrefixes`,
  `client/daemon/daemon.go:827-848`, and the addresses others see it at: `self.public_addr` and,
  on the userspace datapath, the mappings its relays reported, `client/daemon/apply.go:260-275`):
  1. *first*, private addresses (RFC 1918/4193 and 100.64.0.0/10) that can reach the peer from
     here: on a subnet of this node when the peer is behind the same NAT (one of its candidates
     is on an address in `Local.Public`) or this node knows no public address of its own; or
     on another subnet when the peer is behind the same NAT. Those on a subnet of this node
     come before the others;
  2. then *public* addresses in map order; IPv6 ones only if this node has a global,
     non-private IPv6 address on an interface (or the address is on one of its subnets);
  3. *last*, private addresses on a subnet of this node when the peer is behind another NAT
     (more likely someone else's network with the same numbers).

  Loopback, link-local, unspecified and multicast addresses, and private ones that fit none of
  the above, are left out. The **walk list** is the first 4 (`maxDirectTries`), except that if
  that leaves out a whole address family present further down, the 4th place goes to the first
  address of that family; the **probe list** is the first 8 (`maxProbeCands`). A change of
  either list starts the search for a direct path over (§10, §11.9). Up to v0.5.7 the walk list
  was `[pickEndpoint(usable, …)]` followed by `usable` in map order, cut to 4 (for a
  dual-stack peer behind NAT those were its private and IPv6 addresses, and its public mapping
  was never tried), and the same 4 were probed.
- per peer, `PeerInfo.Punch2` = its `client_version` is a release and v0.5.8 or later (§10), and
  its **tranche name** from the map entry, if the entry has one (`SetPeerTranches`,
  `client/daemon/apply.go:338-340,378-381`).
- `NetMap.relays`, `NetMap.tickets` and (v0.5.8) `NetMap.relay_tickets`, given to the relay
  manager only if the map is not quarantined and its lease has not expired; otherwise the
  manager is given no relays (all relay connections close) (`client/daemon/apply.go:220,382-386`).
- the current peer set (`Paths.Has`), used to filter deliveries and punch probes, and the map's
  `revoked_serials`, used to refuse relay certificates (§5.1).

### 11.2 Relay manager lifecycle

- `UpdateTickets(relays, tickets, relay_tickets)` (`relaynet.go:229-291`; `Update` is the same
  without per-relay bundles). Each relay's **bundle** is `relay_tickets[relay.name]` if present,
  else `tickets` (**v0.5.8**). A relay object is stopped (its connection closed by closing the
  socket, without a TLS close_notify, `relaynet.go:372-383`) when the relay left the map, when
  it has no bundle, or when its **name, identity or endpoint list** changed (`sameConn`,
  `relaynet.go:303-307`). **Since v0.5.8** a change of `priority` or `serves` only updates the
  running object (up to v0.5.7 any change of the relay's JSON description restarted it).
- **New tickets (changed in v0.3.x and again in v0.5.8;** `setTickets`, `relaynet.go:315-441`;
  finding W7**).** A running relay is never restarted for new tickets: it re-registers **over a
  second connection while the first keeps serving** (upstream commit 626eaca; test
  `TestNewTicketsKeepRelayUsable`). Since v0.5.8 it does so only when there is a reason:
  - at once, if the new bundle does not *say* what the registered one says: a different
    `src_node`, `src_key`, `relay` or set of `dsts` (order and `issued`/`expires` aside), or a
    bundle the client cannot read;
  - otherwise the newer bundle is kept for later, and registered when **half the registered
    bundle's life** (`issued` to `expires`, 12 h for a 24 h lease) is over, or 30 s before the
    registration's `expires`, whichever comes first (`renewIn`, `renewDue`,
    `relaynet.go:705-739`);
  - never sooner than **1 minute** after the current registration was made (`minReregister`),
    whatever `RelayRegistered.expires` says: a relay that names an early end does not get the
    node back faster (finding #84);
  - `Reregister()` (new in v0.4.1, `relaynet.go:401-413`), which the client calls after every
    successful node-certificate renewal (03 §7.1), re-registers at once whatever the bundles
    say, so a registration made with a certificate the coordinator just retired is replaced
    before the relay drops it.

  Up to v0.5.7 every map's freshly signed tickets (`issued` = map build time) re-registered the
  node with every relay. Since v0.5.7 the coordinator sends a node a map only when it changes
  something for that node or when the lease the node holds is half over (`03-node-api.md` §5.9),
  so a v0.5.8 node with a v0.5.8 coordinator re-registers with a relay about every 12 h, or
  when its peer set, that relay's `serves` or the relay itself changes. Relays MUST still
  tolerate frequent re-registration and a node briefly holding two connections; the
  newest-wins rule (§5.5) drops the older one.
- Per relay (`run`, `register`, `session1`, `relaynet.go:442-810`):
  1. Requires a `tls` endpoint (the first one listed); a relay without one is never used.
  2. Resolves the TLS host (IP literal or DNS name) and, if present, the first `udp` endpoint's
     host. Until a connection has been made the first UDP address resolved is used.
  3. TLS-dials with the node certificate, SNI and `ServerName` = `relay.identity`, TLS 1.3,
     pinned root, revocation check (§5.1); since v0.5.8 up to 4 TLS addresses in turn and TCP
     keep-alive 45/45/4. After connecting, it picks the relay's UDP address for this
     connection (§6.3).
  4. Registers (§5.2) with the relay's bundle and `caps: ["bind-check"]`; refuses an answer with
     `error` or a malformed one; installs session, key, counter 0, a fresh replay window, a new
     send queue (since v0.5.7, §11.3) and the session's bind-check mode (§5.4); sends one beat
     at once (Bind + Echo, or BindCheck, §6); and starts the connection's reader and writer.
  5. Reads stream frames (Deliver, Status) until the connection ends. When a re-registration is
     due (above), it registers again on a **new** connection; on success it installs the new
     session, starts the new connection's reader and writer, closes the old connection (a TLS
     close), waits for the old reader to end and sends a beat for the new session. On failure it
     keeps the current registration and tries again after 5 s, doubling to 60 s (up to v0.5.7:
     `min(5 s, expires − 30 s − now)`, at least 1 s). Frames still waiting in the old
     connection's queue when it is closed are lost.
  6. When the connection fails or closes: the registration is cleared if that connection still
     held it, then it waits its back-off (or less, if new tickets or a renewed certificate
     arrive meanwhile, v0.5.8) and repeats with the relay object's **current** bundle. The
     back-off is 2 s, doubling to 60 s across consecutive failures, and reset to 2 s after a
     session in which the relay accepted a registration **and which lasted at least 1 minute**
     (`minSession`, v0.5.8; up to v0.5.7 any session that registered, so a relay that took
     registrations and hung up had the node back every 2 s).
- Every 20 s for every relay: the per-destination clean-up of §7.1 and one beat: Bind (if
  registered, next counter) and Echo (if the UDP address is known), or in a `bind-check`
  session one BindCheck (§6.5).
- **How the client ends a connection (since v0.5.7).** The client can end a connection by
  closing its TCP socket without sending a TLS close_notify (`hangUp`, `relaynet.go:381-383`),
  because a close_notify is a write and "can block for seconds on a relay that stopped
  reading". It always does so after a BadSession (§7.1) and after a failed stream write
  (§11.7), and it may do so when a relay object is stopped, depending on which of two
  goroutines closes first. The old connection of a re-registration (step 5) is still closed
  with a TLS close. A relay MUST treat a connection that ends without close_notify like any
  other closed connection (§5.5).

### 11.3 Sending through a relay (`relaynet.go:640-669,1166-1211`)

- UDP is used when `now − udpOK < 60 s` (an EchoReply or, v0.5.8, a BindAck arrived within the
  last 60 s), the UDP address is valid, and the relay is registered: send the UDP-form Data
  (session, next counter, MAC) to the relay's UDP address, from the shared socket (§11.6).
- Otherwise, if the relay has a registered TLS connection: the stream-form Data,
  length-prefixed, is put on that connection's **send queue** (since v0.5.7). The queue holds
  256 frames (`sendQueue`). The sender never waits: if the queue is full the frame is dropped
  (`relay send queue full`), "as a full socket buffer would". One writer per connection takes
  the frames in order and writes each with a **5 s write deadline** (`writeTimeout`); what a
  failed or timed-out write does is in §11.7.
- Otherwise: the send fails (`relay unavailable`) and the datagram is dropped.
- In the first two cases the destination and the time are noted for §7.1 and §11.8.

Up to v0.5.6 the sender itself wrote the frame to the TLS connection, under a per-connection
lock and with the same 5 s deadline, so a relay that stopped reading held up all of that
node's traffic through it (upstream finding #35; test `TestStalledRelayNeverBlocksSend`,
`client/relaynet/relaynet_test.go:211-275`). The frames a relay receives are the same; they
arrive in the order they were queued.

### 11.4 Relay choice (`Usable`, `relaynet.go:1213-1283`; `relayFor`, `paths.go:909-975`)

`Usable(dst)` lists relays that are registered, not exhausted (`now > exhaustedUntil`) and not
marked unreachable for `dst` (`now > unreachable[dst]`), and **since v0.5.8** (findings #38,
#103) only those that

- serve `dst`'s tranche: the relay's `serves` (tranche names, from the map) is empty, or
  contains `dst`'s tranche name, or `dst`'s tranche is not known (a trimmed reply-only entry has
  none, so any relay may carry it as far as this rule goes);
- and whose **registered** bundle names `dst` among its `dsts` (when the bundle could be read);
  the relay would refuse every other frame with Denied, having learned whom this node talks to.

The list is sorted first by whether the relay is **stalled** (`now < stalledUntil`, §11.7;
since v0.5.7), then by `priority` ascending, then measured RTT ascending (echo or, v0.5.8,
BindAck round trip; no RTT yet = 1 h), then name. A stalled relay is still in the list: it is
used when no other relay is usable. A UDP path is not required for a relay to be usable.

The relay for a packet is chosen **per packet** (WireGuard datagrams and PQ messages alike) by
`RelayFor(peer)`: the first relay of `Usable(peer)` that is not passed over for that peer
(§11.8); if every usable relay is passed over, `Usable(peer)[0]`; if none is usable, the packet
is dropped. `RelayFor` also notes, per peer, which relay it chose and when (for WireGuard
datagrams separately), which §11.5, §11.8 and §11.9 go by.

### 11.5 Per-peer path state (`Evaluate`, `paths.go:489-577`; `byTraffic`, `paths.go:644-771`)

Modes: `direct`, `punched`, `relay`. The path loop calls `Evaluate` with what the datapath says
of each peer: its current WireGuard endpoint, last-handshake time and (**v0.5.8**) its byte
counters. **When it looks (v0.5.8, finding W1;** `client/daemon/paths.go:15-54,193-268`**):**
every 1 s while data passes, for 15 s after, and for 3 s after a round of punch probes or while
a peer is on trial (§11.9); about 3 s after this node began a handshake; at once after a new map,
a network change or a wake from sleep; otherwise every 30 s (5 s on the kernel datapath, whose
traffic the daemon does not see as it happens); not at all without peers. Up to v0.5.7 it looked
every 1 s. Endpoint changes are pushed to the datapath (`SetEndpoint`) only when the endpoint
actually changes. Initial endpoint when a peer is first configured: the last endpoint set, else
the first walk candidate, else the relay endpoint (`paths.go:472-487`).

`onRelay` = the endpoint is the peer's relay endpoint (virtual address on userspace, loopback
forwarder socket on kernel; §11.6). For every peer in mode `relay` or `onRelay`, `Evaluate` first
runs the relay check of §11.8.

**Without traffic counters** (a datapath that reports none; a v0.5.8 daemon reports counters on
both datapaths, so this applies only until the first byte moves) the v0.5.7 rules apply, except
rule 5: `live` = a handshake within the last 150 s; first matching rule wins:

| # | Condition | Action |
|---|---|---|
| 1 | live ∧ onRelay ∧ a punch-confirmed address exists | set endpoint = confirmed address, mode `punched`, clear confirmation (WireGuard keeps its session; the peer roams to us) |
| 2 | live ∧ onRelay | mode `relay` (no change) |
| 3 | live (direct) | mode stays `punched` if it was, else `direct`; remember endpoint |
| 4 | mode ∈ {direct, punched} ∧ not live | if `now − since < 5 s`: wait. Else if another walk candidate remains: advance to it (mode `direct`). Else: wrap to candidate 0, record "no handshake on any direct address", and if `Usable(peer)` is non-empty set the relay endpoint (mode `relay`), else set candidate 0 again |
| 5 | mode = relay ∧ not live | if `now − since < 15 s`: wait. Else go back to candidate 0 (mode `direct`), or without candidates just reset `since`. (v0.5.7 also passed the relay over here when packets had gone to it; since v0.5.8 only §11.8 does.) |

**With traffic counters (new in v0.5.8, finding P3)** a path is judged by what is sent and what
comes back, not by the age of the handshake:

1. If the datapath's endpoint differs from what the selector last set (the first look, or
   WireGuard roamed to where the peer's packets came from), that is the endpoint now; any
   attempt in progress is forgotten.
2. **Evidence.** An *answer* is a completed handshake or a growth of the receive counter since
   the last look; a *send* is a growth of the transmit counter, a datagram the userspace socket
   wrote to the endpoint (handshake messages included, `noteSent`), or a WireGuard datagram that
   went through a relay while the endpoint is the relay (`evidence`, `paths.go:773-820`).
3. On an answer the endpoint is remembered as **good** (the relay endpoint, or a direct address),
   and any attempt in progress ends.
4. A punch-confirmed address while relayed: switch to it (mode `punched`), as rule 1 above.
5. **Idle:** nothing sent yet, or nothing for 12 s (`idleAfter`). The peer is not broken, only
   quiet: its endpoint rests where the next attempt should begin (`start`, `paths.go:822-847`):
   the good direct address; else, if the good endpoint is a relay and a relay is usable, the
   relay (or a direct trial, §11.9); else the first walk candidate; else the relay. Up to v0.5.7
   an idle peer was walked through the candidates and the relay around the clock, and was on
   the relay most of the time, so that is where sessions began.
6. **Unanswered sends:** a send that is not answered starts a *streak* (or continues one, if it
   came within 8 s, `trickle`, of the previous send). The current endpoint is given up when:
   - without a WireGuard session (no handshake within 180 s) or on a direct trial, i.e. sends
     are handshake messages: after `tries` unanswered sends and `3 s + (tries − 1) × 5 s` since
     the streak began, `tries` = 1 for a trial or a direct address that never answered, 2 for
     the good direct address, 3 for a relay (the peer may still be registering there, or its PSK
     on the way through it);
   - with a session, at the good endpoint: 20 s of unanswered sends (`quietProven`: WireGuard's
     10 s keepalive answer plus two 5 s handshake retries), the last within 8 s;
   - with a session, at any other endpoint: 13 s (`quietOther`), the last within 8 s.
7. **Next endpoint.** An attempt's plan is: the endpoint that just failed, the good endpoint, the
   relay endpoint (only with a session: the path most likely to work, direct ones being found
   again from there), the walk candidates in order, the relay endpoint (`planFor`,
   `paths.go:864-883`); duplicates once. The next entry of the plan becomes the endpoint (the
   relay endpoint is skipped while no relay is usable); after the last the plan starts over.
   The status reason is "no answer on a direct address" after a trial, "no answer on any direct
   address" on moving to a relay, "no answer on any path" when the plan wraps.

Timelines (derived from the code): a peer without a session with N walk candidates and no
good endpoint is tried about 3 s per direct address and 13 s on the relay (three handshake
attempts 5 s apart, as WireGuard sends them); a peer whose session breaks on its good direct
address goes to the relay 20 s after its packets stopped being answered. A peer idle for 12 s
is never moved.

**Keeping a punched endpoint (new in v0.3.x, upstream commit f52905a;** `DeliverFrom`,
`paths.go:997-1030`): for **15 s** after a peer was switched to `punched`, WireGuard datagrams
that still arrive from that peer through a relay are injected into the userspace datapath as
coming from the punched direct address instead of the peer's virtual address. Otherwise
WireGuard, which roams to the source of every authenticated packet, would roam back to the
relay before the peer had seen our direct packets, and the switch would never stick. After 15 s
relayed packets again appear from the virtual address, so a broken direct path heals by
roaming back to the relay. **Since v0.5.8** (finding #57) such an address is *held* for that
peer while it is used this way: the userspace device takes a datagram from it for that peer
only (`PunchHeld`, `paths.go:1052-1088`), as it takes one from a virtual address only for the
peer that address stands for. This is local behaviour; it needs nothing from the peer or the
relay.

Note: docs/relay.md's base section still describes "re-check the lowest-priority relay every
60 s"; there is no such timer — relay choice is re-evaluated per packet (§11.4), Status-driven
exclusions last 5 s or until `resume_at` (at most 25 h), a stalled relay goes last for 1 to 15
minutes (§11.7) and a relay that swallows one peer's frames is passed over for that peer for 10
minutes to 1 hour (§11.8).

### 11.6 Datapath integration

**Userspace datapath** (`magicsock.go`): one UDP socket (the WireGuard port) carries WireGuard,
relayproto frames and punch probes. Inbound datagrams with a virtual source address are dropped
(v0.5.8); those starting with the magic are handled as control (Punch/Punch2 → PunchAck;
PunchAck → confirmation; everything else → relay manager); others go to WireGuard
(`magicsock.go:151-304`). A relayed peer's WireGuard endpoint is a **virtual address** in
`fd73:7562:7370::/48` (ULA, never routed): bytes 12..15 hold a per-peer counter (from 1, stable
for the daemon session), port `1` for WireGuard and `2` for PQ (`paths.go:77-82,244-278`).
WireGuard writes to a virtual address become `Data(channel 1)` via `RelayFor(peer)` (§11.4),
and since v0.5.8 may also be copied to a direct candidate (§11.9); writes to any other address
are noted as sends for §11.5 (`magicsock.go:480-510`). Deliver(channel 1) from a current peer is
injected into WireGuard as if received from the source peer's virtual address (or its punched
address, §11.5), so WireGuard roaming moves peers between paths without new handshakes. Since
v0.5.8 the device accepts a datagram from a virtual address (or a held punched address), and
moves the peer's endpoint to it, only for the peer that address stands for (`05-datapath.md`).
Since v0.5.8 a socket read that fails is retried after a pause (10 ms doubling to 1 s), and
after 8 failures in a row the daemon is told and restarts the session (`magicsock.go:129-198`);
up to v0.5.7 the first failure closed the socket for good.

**Kernel datapath** (`forwarder.go`): the kernel owns the WireGuard socket, so:
- the relay manager uses its **own** ephemeral UDP socket (all addresses, OS-chosen port) for
  Echo, Bind/BindCheck, UDP Data and receiving Deliver/Status/BindAck (`relaynet.go:173-212`);
- for each relayed peer the forwarder opens a UDP socket on `127.0.0.1:<ephemeral>` and that
  becomes the peer's kernel WireGuard endpoint. Datagrams arriving there **from
  `127.0.0.1:<wg port>` only** are sent as `Data(channel 1)` to the peer via `RelayFor(peer)`;
  other sources are ignored. Deliver(channel 1) from the peer is written from that same socket to
  `127.0.0.1:<wg port>`, so the kernel sees a consistent endpoint and roams to a direct address by
  itself when the peer appears there. Sockets are opened only for current peers and closed for
  peers no longer in the map (`forwarder.go:35-100`).
- No punching, no copies (§11.9) and no Mapped/NAT reporting on this datapath; since v0.5.8 an
  idle relayed peer's endpoint rests on a direct candidate now and then instead (§11.9).

**PQ messages** (both datapaths; `pqEndpoints`, `client/daemon/apply.go:106-124`; `wirePQ`,
`client/daemon/wiring.go:326-341`): **since v0.5.8** each peer's PQ endpoint list is its walk
candidates' addresses at its PQ port, then its virtual PQ address (`…:2`), the relay path, last
(up to v0.5.7 the relay path came first); the PQ manager never leaves an exchange to the relay
path alone while the peer has addresses of its own (`06` §7.2). PQ frames addressed to the
virtual address are sent as `Data(channel 2)` via `RelayFor(peer)`, and Deliver(channel 2) is
injected into the PQ exchange as coming from the source's virtual PQ address. PQ messages do not
count as sends for §11.5 and are never copied. PQ framing is in `06-pq-psk.md`.

**Deliveries from non-peers** (both datapaths): the relay manager drops every Deliver whose `src`
is not a current peer before handing it to the datapath (`relaynet.go:1006-1009`, `IsPeer` =
`client/daemon/wiring.go:271-273`), so a misbehaving relay cannot make a node allocate virtual
addresses, sockets or goroutines for arbitrary keys.

### 11.7 A relay that stops taking frames on its stream (since v0.5.7)

(`serve`, `relaynet.go:636-669`; `writeFailed`, `relaynet.go:671-702`; `Usable`,
`relaynet.go:1213-1283`; tests `TestStalledRelayNeverBlocksSend`,
`client/relaynet/relaynet_test.go:211-275`, and `TestPathsPriorityAndCap`,
`client/relaynet/paths_test.go:88-116`; upstream finding #35. Unchanged in v0.5.8.)

When the writer of a relay's TLS connection (§11.3) gets an error from a write, or the write
is not taken within 5 s:

1. **If that connection is still the relay's registration, the registration is dropped at
   once:** no connection, no send queue, not registered. `Usable` leaves the relay out and
   `Send` fails with `relay unavailable` until a new registration is installed; the relay's
   error text becomes `write: <error>`. If the connection is not the registration any more
   (the old connection during a re-registration, §11.2), nothing else changes.
2. The connection's socket is closed without a TLS close_notify. If it held the registration,
   that ends the session; the relay object waits its back-off (2 s after a session that
   registered and lasted a minute, v0.5.8) and registers again (§11.2 step 6).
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
is back". The mark is kept per relay object, in memory; it is lost when the relay's name,
identity or endpoints change (v0.5.8; up to v0.5.7 any change of its description) or the
daemon restarts.

What leads up to it: a relay that stops reading lets the client's TCP send buffer fill; one
write then blocks for 5 s and times out. Until then up to 256 frames wait in the queue and
further frames are dropped (§11.3); the frames in the queue at that moment are lost. Only the
stream is watched. While a relay's UDP path is fresh (§11.3), Data goes over UDP, nothing is
written to the stream, and a relay that drops what it is given is found only by the missing
answers (§11.8).

**Interop note (relays).** A relay MUST keep reading the stream of every registered connection
(§12.1 item 14). One that pauses long enough for a client's write (since v0.5.7) to wait 5 s
loses that client's registration and, once the client is back, carries its traffic only when no
other relay can, for 1 to 15 minutes. The v0.5.8 relay reads each stream in its own goroutine
and does not wait for a destination while it reads (the delivery queue of §8.2 drops instead),
so it does not meet this in normal operation. A client up to v0.5.6
gave such a relay its write deadline too, but on the datapath's goroutines, and kept the relay
first in line.

### 11.8 Passing a relay over for one peer (since v0.5.7; changed in v0.5.8)

(`passOver`, `paths.go:579-656`; `pick`, `paths.go:231-240`; `via`/`hears`,
`relaynet.go:1112-1149`; test `TestRelayPassedOverAfterSilentRounds`,
`client/relaynet/paths_traffic_test.go:407-503`; upstream findings #35, P3.)

A relay that accepts a node's frames for a peer and delivers nothing back keeps that pair apart
although another relay could carry them. The client keeps, per peer, the relay `RelayFor` last
chose for it (§11.4) and `avoid[name] = (until, hold)`, the relays passed over for this peer;
and per relay and peer (`via`): when a frame for the peer last went to that relay (`sentTo`,
§7.1; kept 10 s) and when the relay last *answered for* the peer, i.e. delivered a frame from it
or sent an applied NotRegistered/Denied about it (`heard`, kept 2 min; **new in v0.5.8**).

**Rounds (v0.5.8).** At every look at a peer in mode `relay` or on its relay endpoint
(§11.5), for the relay last chosen for it:

- frames are *going out* when a frame for the peer went to the relay within the last 2 s and
  after the relay last answered for it; a **round** begins at the first look that sees this
  and lasts 15 s (`tryRelayFor`);
- a round that is over counts as **silent** if frames were still going out at least 7.5 s into
  it; a round that is over and not silent (a lone packet or a short burst) sets the count of
  silent rounds back to 0;
- the count also goes back to 0 when the relay answered for the peer since the current round
  began (or since the last one ended), when no round has begun for more than 30 s after the
  last one ended, and when `RelayFor` chooses another relay for the peer;
- after **3 silent rounds in a row** (`passOverAfter`) the relay is passed over for the peer:

```
hold  = 10 min                      # relayAvoidFor: no mark for this relay yet, or its last one
                                    # ended more than 1 h ago
      = min(2 · previous hold, 1 h) # otherwise (maxRelayAvoid): 20 min, 40 min, 1 h, 1 h, …
until = now + hold
```

  and if then no usable relay is left that is not passed over, all of the peer's marks are
  **cleared** (every relay had its turn: the peer is probably the one not answering, which says
  nothing about any relay).

Passing a relay over changes no endpoint: the peer's next packet goes to the next relay by
`RelayFor` (§11.4), and the rounds start over for it. A peer that is offline does not move
traffic to a lower-priority relay: its relay answers NotRegistered, which counts as an answer.
A handshake that was merely late no longer costs a relay its place.

**v0.5.7** passed the relay over after **one** 15 s round in mode `relay` without a handshake,
if packets had gone to a relay in that round (rule 5 of §11.5), and then stayed in mode `relay`
for the next relay's 15 s; an offline peer or a slow handshake could thus put a relay of better
priority aside for up to an hour.

Properties (both versions):

- Marks are per peer: a relay passed over for one peer still carries the others. They are in
  memory, kept for as long as the peer stays in the map, and keyed by relay **name**.
- A mark ends only by time or by the clearing above. When it ends, the peer's packets go to
  that relay again if it is the best usable one; if it still swallows them, three more silent
  rounds (45 s) pass it over again, for twice as long.
- The 5 s exclusion after a NotRegistered or Denied (§7.1) works as before, per destination
  and inside `Usable`.
- Nothing here is visible to a relay or to the peer except which relay a node's frames arrive
  through.

### 11.9 Trying a direct path without punching (new in v0.5.8)

(`relayFor`, `paths.go:916-975`; `start`, `paths.go:822-847`; `WriteToUDPAddrPort`,
`magicsock.go:480-510`; tests `TestRelayedDatagramsAlsoGoDirect`,
`client/relaynet/punch2_test.go:321-404`, `TestRelayedPeerTriesDirectWhenIdle`,
`client/relaynet/paths_traffic_test.go:596-695`; finding W6.)

**Packet copies (userspace datapath).** When WireGuard sends a datagram to a relayed peer that
has walk candidates, and some relay currently answers UDP (`udpOK` fresh), the node sends the
same datagram, unchanged, **also directly** to one candidate for 1 s (`copyFor`): every datagram
of that second, not a few, because one that went through the relay alone would pull the peer
back to the relay before its answer arrived. The tries come 30 s, 1 min, 2 min, then every 5 min
apart while WireGuard traffic flows through the relay; each try takes the next walk candidate in
turn. The schedule starts over when a direct endpoint answers, when the candidates change, and
on a network change or wake (`Kick`). If the direct copy arrives first, the peer's WireGuard
takes it (the relayed copy is then a replay and is dropped), roams to the source and answers
there; this node's WireGuard roams when that answer arrives. If no copy arrives, nothing
happened. PQ messages are never copied.

What this means for others: **the relay** still receives every datagram and forwards it as
usual (copies are extra direct datagrams, not fewer relayed ones), so it charges the same egress;
**the peer** receives each such datagram twice for that second and MUST drop the second as a
WireGuard replay, which every WireGuard implementation does. A v0.5.7 peer handles this like any
roam; nothing new is required of it.

**Direct trials (kernel datapath).** A node without a userspace socket cannot copy or punch. There
an idle relayed peer (§11.5 step 5) whose last answer came through a relay rests its endpoint on
its first walk candidate now and then (the same 30 s, 1, 2, 5 min spacing, only while some relay
answers UDP), as a *trial*: the next datagrams go there, and if one goes unanswered for 3 s the
plan moves on to the relay. Without this nothing would ever take such a peer off its relay.

## 12. Normative requirements summary

### 12.1 Relay MUST

1. Listen on UDP and TCP; require TLS 1.3 with a verified client certificate chaining to the
   pinned mesh root, present its relay identity chain, and extract the node identity with the
   `ParseIdentity` rules (§5.1). (A v0.5.8 relay presents its certificate only to a client whose
   SNI names it; a from-scratch relay MAY do the same, and MUST NOT require anything of the SNI
   beyond that, §5.1.)
2. Read exactly one registration (≤ 65535 bytes, stream-framed JSON) after the handshake, validate
   it in the order of §5.3 (including the revoked-serial check, and the `relay` and `serves`
   checks when it implements v0.5.8), and answer with `RelayRegistered` (§5.4), naming in `caps`
   only capabilities the request listed and it implements; close the connection after a
   refusal. Ignore unknown fields and unknown capability names.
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
    EchoReply, Deliver, Status and BindAck from the address and port of its advertised `udp`
    endpoint (§7).
14. (**For clients on v0.5.7 or later.**) Keep reading the stream of every registered
    connection: a client whose stream write is not taken within 5 s drops its registration and
    puts the relay behind all others for 1 to 15 minutes (§11.7). Treat a connection that ends
    without a TLS close_notify like any other closed connection (§5.5, §11.2). Send
    NotRegistered and Denied only in answer to a Data frame, with that frame's `dst`, and
    without delay: such a client ignores any other (§7.1).
15. (**For `bind-check`, v0.5.8.**) If it names `bind-check` in a reply: answer every accepted
    BindCheck of that session (counter newer than the last, within its pace) with a BindAck to
    the BindCheck's source, with a fresh nonce and the observed address; use an address for UDP
    deliveries only after a BindCheck from it echoed the nonce last sent there, and only while
    that repeats within 60 s; ignore Bind and Keepalive in that session; never send BindAck on
    the stream (§6.5). Ignore a BindCheck in a session without the capability.
16. Ignore a UDP frame type it does not know, silently (§1).

### 12.2 Client MUST

1. Connect to every relay in a non-quarantined, unexpired map that has a `tls` endpoint, verify the
   relay certificate against the pinned root and `relay.identity`, refuse it if its serial is in
   the map's `revoked_serials`, and present its node certificate chain (TLS 1.3).
   Send the TLS SNI `relay.identity` (v0.5.8 relays refuse a handshake without it, §5.1).
2. Send a bundle from the map verbatim as `RelayRegister.tickets` in the first stream frame —
   `relay_tickets[relay name]` when the map has it, else `tickets` (v0.5.8; a client that uses
   only `tickets` still works, §13) — never a frame of more than 65535 bytes (§3.11), and refuse
   to use a reply with an `error` or wrong-length `session`/`key`. List in `caps` only
   capabilities it implements, and use one only if the reply names it.
3. Re-register before `expires` (30 s before) and whenever the map's bundle for that relay says
   something new (v0.5.8 waits until half the registered bundle's life when only the times
   changed, and never re-registers for `expires` sooner than a minute after registering); it
   SHOULD do so on a new connection before closing the old one (§11.2).
4. In a session without `bind-check`: send Bind to the relay's UDP endpoint right after
   registering and at least every 20 s (relays consider a binding fresh for only 60 s), from the
   socket on which it wants deliveries. In a `bind-check` session: send BindCheck at those times
   instead, echo the nonce of the last BindAck, and send the next BindCheck at once after an
   unconfirming BindAck (a few times at most) (§6.5). Either way the counter starts at 1 for each
   registration and grows by one per UDP frame (Bind, BindCheck and Data).
5. Use UDP Data only while the UDP path is confirmed (an EchoReply from the relay's UDP address,
   or a BindAck, within 60 s), otherwise use the TLS stream; accept Deliver on both.
6. Accept a UDP Deliver, Status or BindAck only from a relay's UDP address, with a valid MAC
   under that relay's current session key and a counter its replay window accepts (a window that
   gives an answer for every counter, 2⁶⁴−1 included: §3.12; clients before v0.5.4 hang on it);
   drop deliveries from keys that are not current peers.
7. Honour Status: LimitReached → stop using that relay until `resume_at` (since v0.5.7: at most
   25 h); NotRegistered/Denied → avoid that relay for that destination for a while (5 s, and
   only when the Status answers a frame the client sent to that destination, a current peer,
   through that relay within the last 10 s: §7.1); BadSession → re-register (the relay is not
   used until it has). Do not expect a Status for every refused frame (§7).
8. Choose relays by `priority` ascending first (the v0.5.8 client tie-breaks by RTT, then name;
   puts a relay whose stream stalled behind all others; uses a relay for a peer only if it serves
   the peer's tranche and the registered bundle names the peer; and passes a relay over for a
   peer after three silent rounds: §11.4, §11.7, §11.8). Using a relay whose `serves` excludes
   the peer's tranche only earns Denied or NotRegistered.
9. Treat relayed WireGuard and PQ payloads exactly as if received directly from the peer (they are
   authenticated end to end; the Deliver `src` key only selects the peer).
10. On the userspace datapath, answer only authenticated probes from current peers with an
    authenticated PunchAck (§3.10, §3.14, §10), and confirm a punch only from an authenticated
    PunchAck from the probed address (compared unmapped). Send Punch2 only to peers whose map
    entry says v0.5.8 or later; a client that implements Punch2 answers Punch2 from any current
    peer within the time window and once per time value, and SHOULD NOT answer Punch from a peer
    known to be on v0.5.8 or later. A client that does not implement Punch2 sends and answers
    Punch only, and v0.5.8 peers then use Punch with it as long as its map entry shows an older
    version.
11. Report `mapped`/`nat` only when the echoes (or BindChecks) were sent from the WireGuard
    socket.
12. (**Since v0.5.7; SHOULD.**) Not let a relay decide what the client remembers or where its
    traffic waits: apply a NotRegistered or Denied only for a current peer it just sent to
    through that relay, and bound the state kept per relay (§7.1); never wait for a relay's
    stream on the path that sends datagrams (§11.3); stop using a relay whose stream no
    longer takes frames (§11.7); and try another relay for a peer that a relay does not serve
    (§11.8). None of this is needed to interoperate with a relay that behaves; all of it is
    local, and a relay cannot tell whether a client does it.
13. (**v0.5.8; SHOULD.**) Not come back faster than a relay deserves: back off after sessions
    shorter than a minute, and do not re-register for `expires` sooner than a minute after the
    last registration (§11.2); pace punch answers (§10). Drop any datagram whose source is
    inside the virtual prefix it uses for relayed peers (§11.6).

---

## 13. Compatibility (informative but relevant to interop)

- **relayproto version 2 is not compatible with version 1, and there is no negotiation.** The
  version is the third magic byte; v0.3.x nodes and relays send `"SR" 0x02` and treat anything
  else as "not a relay frame", and v0.2.x ones do the reverse (`relayproto.go:41-45`; v0.2.1 contract, `07` §3).
  The registration (JSON over TLS, §5.2–5.4) did not change, so across versions **registration
  succeeds but nothing else works**:
  - a **v0.3.x client with a v0.2.x relay** registers, but its Bind and Echo (UDP) and its stream
    Data are ignored by the relay, and the relay's stream Deliver/Status (version 1) are ignored by
    the client. The client never gets an EchoReply, so it sends over the stream; the relay counts
    as **registered and usable** (`Usable` does not require UDP), so peers whose direct paths fail
    are moved onto it and their traffic is silently lost; because no Status ever comes back, a
    client up to v0.5.6 never steers to another relay. A v0.5.7 client does, peer by peer: after
    15 s without a handshake it passes that relay over for the peer; a v0.5.8 client after three
    15 s rounds of frames going out with nothing coming back; either then uses the next usable
    relay, if its map has one, and comes back to the first when the mark ends (§11.8; derived
    from the code, not run against a v0.2.x relay). (A v0.5.8 client would also fail the TLS
    handshake with no v0.2.x relay: SNI is only required by v0.5.8 relays.) The same holds for
    a **v0.2.x client with a v0.3.x relay**, except that a v0.2.x client has no such rule.
  - relayed traffic between a v0.2.x node and a v0.3.x node is impossible through either kind of
    relay (each relay speaks only one version, and each node only one).
  - punch probes are ignored across versions (a v0.3.x node never answers an SR1 Punch; a v0.2.x
    node passes an SR2 Punch to WireGuard, which drops it).

  A deployment SHOULD therefore upgrade all relays and all clients together. During a mixed period
  a relay that a client cannot speak to is worse than none when it has the better `priority`. The
  coordinator does not filter relays by version (`server/coord/netmap.go:237-272`); `serves`
  (`08` §3) is the only lever (e.g. serve upgraded tranches only from upgraded relays).
- Clients older than v0.2.0 do not register with relays and do not answer Punch. A v0.5.8 node
  relaying to such a peer gets `NotRegistered`, which counts as the relay answering (§11.8).
  Since v0.5.5 no path carries traffic between the two in any case: they have no PQ PSK
  (`06` §10.2).
- A v0.1.x coordinator sends maps without `relays`/`tickets`; a v0.5.8 client then runs no relay
  connections (`UpdateTickets(nil, nil, nil)`), and path selection keeps retrying direct
  candidates.
- The PQ exchange over a direct path is unaffected by the relayproto change (`06` §10).
- **Among relayproto-2 releases** (v0.3.x … v0.5.8) nodes and relays interoperate in every
  combination; v0.5.4 changed no frame and no rule that a peer numbering its frames from 1 can
  observe, and v0.5.5, v0.5.6 and v0.5.7 change nothing in this protocol (v0.5.5's relay is the
  v0.5.4 code; v0.5.6's differs only in how it treats connections before the TLS handshake,
  §5.1; v0.5.7's relay engine is v0.5.6's, and its client differs only in local rules). v0.5.8's
  additions are negotiated (§5.2, §5.4) or sent only to peers known to be new (§10). The one
  old difference is the replay window's last counter (§3.12): relays and clients before v0.5.4
  can be stopped by a registered peer that sends it.

**v0.5.8 in mixed deployments** (what each side sees; the sibling Windows and Android clients
built from the v0.5.7 contract are "v0.5.7 clients" here):

| Pair | What happens |
|---|---|
| v0.5.7 client → v0.5.8 relay | Registers with the legacy `tickets` (no `relay` field, so check 3a passes) and no `caps`: a session without `bind-check`. Bind binds as before, Echo is answered (from a fresh binding's address out of the node's own bucket; before the binding, from the per-source and relay-wide budgets). **Unless the relay runs with `RELAY_REQUIRE_BIND_CHECK=true`**: then the node's Binds bind nothing and every delivery to it goes on its TLS stream (its UDP Data is still accepted), which works but costs it latency and the relay TCP buffering. The client MUST send the SNI (§5.1); it is refused (check 8) if the relay's `serves` excludes its certificate's tranche, which the coordinator also reflects by leaving the relay out of its map. It sees at most 20 Status frames a second, and new connections paced per source (§5.1). Nothing else differs. |
| v0.5.8 client → v0.5.7 relay | Registers with the per-relay bundle; the relay ignores `caps` and the bundle's `relay` field, and answers without `caps`, so the client uses Bind and Echo as in v0.5.7 (§5.4). The bundle lists only the peers the relay serves, so the relay learns less. EchoReplies count only from the relay's UDP address (§6.3). Nothing on the wire is new to the relay. |
| v0.5.8 client ↔ v0.5.8 relay | `bind-check` session: BindCheck/BindAck every 20 s, no Echo (§6.5). |
| v0.5.8 node ↔ v0.5.7 peer (direct) | Punch both ways (the v0.5.8 node sends Punch because the peer's map entry says v0.5.7, and answers its Punch, paced). Packet copies from the v0.5.8 side reach the v0.5.7 peer as duplicate WireGuard datagrams, one of which its replay window drops (§11.9). |
| v0.5.8 node ↔ v0.5.8 peer (direct) | Punch2 both ways; each ignores the other's Punch. |
| v0.5.8 relay with no `serves` / v0.5.7 coordinator | A v0.5.7 coordinator sends neither `serves` nor per-relay bundles: the v0.5.8 relay serves every tranche and accepts every bundle (check 3a has nothing to compare), as a v0.5.7 relay does. |

Neither side has to be upgraded first. The order upstream recommends (`docs/relay.md`): relays
and clients in any order; `RELAY_REQUIRE_BIND_CHECK=true` only once no client older than
v0.5.8 is left, since it turns UDP deliveries off for them (not their relaying).

---

## 14. Interop notes and docs/code differences (summary)

- **Interop note:** relayproto v2 (v0.3.x) and v1 (v0.2.x) do not interoperate; cross-version
  registrations succeed and then black-hole relayed traffic (§13).
- **Interop note:** registrations > 65535 bytes were silently truncated by clients up to v0.5.7;
  a v0.5.8 client fails the attempt instead (§3.11).
- **Interop note:** the client reads the registration *reply* with a 4096-byte limit; a relay
  must keep the reply small (it is ~150 bytes, ~170 with `caps`).
- **Interop note:** clients up to v0.5.8 send Bind every 20 s (or BindCheck, §6.5) and never
  Keepalive (§6.2).
- **Interop note (v0.5.8 relays):** the relay certificate is sent only to a client whose TLS SNI
  is one of its DNS names (§5.1); new connections are paced (4/s, burst 32 per source; 16/s,
  burst 128 per IPv6 /48) and the pre-handshake budget is also 32 per /48 (§5.1); Status frames
  are paced 20/s per node on UDP and stream together (§7); `RELAY_REQUIRE_BIND_CHECK=true`
  leaves clients without `bind-check` (every v0.5.7 client) with stream deliveries only (§6.1).
- **Interop note:** a re-registration costs a TLS connection; v0.5.8 clients re-register only
  when the bundle says something new, at half its life, or 30 s before `expires`, and not
  sooner than a minute after the last (§11.2). A relay must still allow a node more than one
  connection (v0.5.8 relays allow 4).
- **Interop note:** a LimitReached with `resume_at = 0` excludes the relay for no time (§7).
- **Interop note (clients since v0.5.7):** a NotRegistered or Denied is believed only for a
  current peer the client sent to through that relay in the last 10 s (§7.1); a relay whose
  stream takes no frame for 5 s loses the registration and goes behind all other relays for 1 to
  15 minutes (§11.7); a relay that swallows a peer's frames is passed over for that peer for 10
  minutes to 1 hour (v0.5.7 after 15 s without a handshake, v0.5.8 after three silent 15 s
  rounds, §11.8); connections can end without a TLS close_notify (§11.2). A full client send
  queue (256 frames) drops frames instead of delaying them (§11.3).
- **Interop note:** relays and clients from v0.3.x to v0.5.3 hang on a MAC-valid frame with
  counter 2⁶⁴−1 that follows one within 1023 below it; fixed in v0.5.4 (§3.12).
- **Interop note:** Echo is the only unauthenticated relay answer; it is padded (35 → ≤ 35 bytes)
  and rate limited, so it does not amplify. EchoReply is unauthenticated, so an on-path attacker
  can still forge the mapping a client without `bind-check` learns (and reports to the
  coordinator); since v0.5.8 a client accepts it only from the relay's UDP address, a
  `bind-check` session learns the mapping from the authenticated BindAck instead, and the
  coordinator uses an IPv4 mapping only if it is on the address the node's syncs come from
  (§6.3, §6.4).
- Fixed since v0.2.1: IPv4 hole punching on the userspace datapath (§10); BadSession reflection to
  unauthenticated sources (§7); the never-reset reconnect backoff (§11.2); every new map closing
  all relay connections before re-registering (§11.2).
- docs/relay.md vs v0.5.8 (the doc gained a "v0.5.8 additions" section, which matches the code
  in what it says, except as noted):
  - the base section's client rule "NotRegistered/unreachable → next; re-check the
    lowest-priority relay every 60 s" is still there; there is no such timer, and the doc does
    not describe the 10 s condition on a Status (§7.1), the send queue or the stalled-relay
    ordering (§11.3, §11.7); the additions describe the v0.5.8 pass-over (§11.8);
  - the additions say "A node offers a relay for a peer only if the relay's `serves` … holds the
    peer's tranche"; the code also offers it when the peer's tranche is not known, which is the
    case for every reply-only peer of a v0.5.8 coordinator (§11.4);
  - the additions say the relay "answers every BindCheck at its source address"; it answers only
    one with a newer counter than the last and within the node's BindAck pace (§6.5). The
    comment on `api.RelayCapBindCheck` says the relay "answers a Bind with an authenticated
    BindAck"; it answers BindCheck, and ignores Bind in such a session (`core/api/api.go:381-386`);
  - the additions say eviction from a full pre-handshake budget "takes from the source holding
    most"; it takes that source's oldest connection (§5.1);
  - the base section gives the pre-handshake budget (256, 8 per source) but not what a full one
    does;
  - usage flush every 5 s (doc: "fsynced at least every 10 s");
  - kernel-datapath echoes go from a separate ephemeral socket and no Mapped/NAT is reported (doc:
    "from the PQ socket (kernel datapath)");
  - userspace socket code is `client/relaynet/magicsock.go` (doc: `client/magicsock`);
  - per-node rate burst: the doc says "100 Mbit/s, 2 MB burst"; the code's bucket is
    `max(2 MB, rate/4)` = 3.125 MB at the default rate (`engine.go:258`);
  - "`Status(BadSession)` on the TLS stream only": the relay can also send it over UDP in the race
    of §7 (MAC'd, to an authenticated sender);
  - "v0.2.1 nodes' unauthenticated probes (wire version SR1) are ignored; punching is an
    optimisation, relays still work": relays do **not** work between v0.2.x and v0.3.x either
    (§13).

## 15. Open questions

- Ticket key rotation: v0.5.8 has no rotation mechanism (see `08` §5); behaviour during a rotation
  (relays keep one key; registrations verified under the old key survive until expiry, new
  registrations with old-key tickets fail with `bad ticket signature`) is derived from code, not
  exercised by any test. With make-before-break re-registration (§11.2) a client whose new
  registration is refused keeps its old one until it expires; with v0.5.8's half-life rule it
  may not even try until its registered bundle is half used.
- `RelayRegistered.expires` equals the ticket expiry; the client does not check it against its own
  clock beyond scheduling re-registration (at least 1 s, and since v0.5.8 at least 1 minute after
  registering).
- The relay→node counter is shared by Deliver, Status and BindAck; it is taken under the relay's
  lock but the datagram is written after the lock is released (`engine.go:1033-1039,1052-1060,
  1112-1135`), so concurrent UDP frames can leave slightly out of counter order; the 1024-frame
  window absorbs this. A from-scratch relay should keep counters strictly increasing per session.
- A LimitReached is still applied from any authenticated Status, with no check that the client
  sent the relay anything (§7.1); v0.5.7 tightened only NotRegistered and Denied. A relay can
  thus take itself out of a client's list for up to 25 h, which harms nobody but its own users.
- In a `bind-check` session a node that changes address keeps getting UDP deliveries at the old,
  still fresh binding for up to 60 s if its BindChecks from the new address go unconfirmed
  (for instance its BindAck pace is used up); its traffic then waits for the stream fallback
  when the old binding goes stale. Derived from the code (§6.5); not exercised by a test.
- Punch2 relies on the peer's `client_version` in the map. A trimmed reply-only entry (a v0.5.8
  coordinator, both nodes sending session tokens, `04` §5.2) has none, so the node that receives
  such an entry always probes with the old Punch, which names the sender's static key (finding #58 stays
  open for them).
- Whether a client's stream writes can stall for 5 s against a healthy relay under load was not
  measured. The relay's reader does not wait for destinations (§11.7), so it is not expected.

---

## 16. Test vectors

[`vectors/relayproto/`](vectors/relayproto/) builds every frame type independently and checks it
byte for byte against the snapshot's `core/relayproto` (builders, `CheckMAC`, `SessionOf`,
`ParseDeliver`, `ParseStatus`, `ParseBindCheck`, `ParseBindAck`, `ParsePunch2`, `PunchKey` from
both sides, `PunchTag`, `MACer`/`AppendDeliver`/`DeliverLen`, `AppendStream`); `go run .` with the
`replace` in its `go.mod` pointing at upstream `f90ed2f`; full output in
[`expected-output.txt`](vectors/relayproto/expected-output.txt). **v0.5.8 adds vectors and changes
none:** every line of the v0.5.7 output is unchanged; the v0.5.8 frames (BindCheck, BindAck,
Punch2) and the stream-framing bounds are inserted after `punch_ack_v4`.

Inputs: session id `000102…0f`; session MAC key `seq(0x20, 32)` = `2021…3f`; txid `a0a1…ab`;
WireGuard private keys `seq(0x10, 32)` (node I) and `seq(0x30, 32)` (node R), giving
`WG_I = d89e3bad…67ff66` and `WG_R = 34e42d4a…8e5847` (the same keys as `06` §9); payload
`040000 00dead`; observed address `198.51.100.7:41641` (and `[2001:db8::7]:41641`); `resume_at`
2026-11-21T15:00:00Z (Unix 1795273200); bind nonce `seq(0xb0, 8)` = `b0b1…b7`; Punch2 at that
same instant: time 1795273200000 ms = `0x000001a1fe9f1180`, epoch 1795273200 / 3600 = 498687.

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
| BindCheck, counter 4, nonce 0 (56; v0.5.8) | `53520212000102030405060708090a0b0c0d0e0f0000000000000004` `0000000000000000` `00000000` `9d31e2b3bb66a2478ac4b848fc2e87ee` |
| BindCheck, counter 5, nonce `b0…b7` (56; v0.5.8) | `53520212000102030405060708090a0b0c0d0e0f0000000000000005` `b0b1b2b3b4b5b6b7` `00000000` `970052b640b2cc684c5883e92aba13d7` |
| BindAck, counter 3, confirmed, IPv4 (44; v0.5.8) | `535202130000000000000003` `01` `b0b1b2b3b4b5b6b7` `04c6336407a2a9` `249d60bad064227eab3d05ef72cff8b1` |
| BindAck, counter 4, not confirmed, IPv6 (56; v0.5.8) | `535202130000000000000004` `00` `b0b1b2b3b4b5b6b7` `0620010db8000000000000000000000007a2a9` `e549da2f55daf1ddb21dcd07bd4548a8` |
| Punch2 tag of I, epoch 498687 (8; v0.5.8) | `395ed8b896af338c` |
| Punch2 from I, time 1795273200000 ms (52; v0.5.8) | `53520232` `395ed8b896af338c` `000001a1fe9f1180` `a0a1a2a3a4a5a6a7a8a9aaab` `00000000` `ceb4bad14c81f6bf89e35f5e02be907b` |

The BindCheck and BindAck vectors use the same session key as the Bind/Deliver ones (the
BindAck MAC key is the receiving node's session key); the Punch2 vectors use `punch_key(I, R)`.
Stream framing: `AppendStream` frames 1 to 65535 bytes (`0001aa` for the single byte `aa`) and
refuses 0 and 65536.
