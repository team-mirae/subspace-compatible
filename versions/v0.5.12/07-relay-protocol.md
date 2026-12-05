<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 07 — Relay protocol (relayproto, node ↔ relay, node ↔ node punching, path selection)

Release: subspace **v0.5.12** (commit c0f35a3). Copyright (c) 2026, Mirae Research.

This document is the wire contract between a **client** (`subspace` daemon) and a **relay**
(`relay serve`), and between two clients for hole punching. It also specifies the client's path
selection, since relay behaviour (freshness windows, status codes) only works with a client that
follows it. The coordinator side (relay tranche, enrollment, `POST /api/v1/relay/sync`, tickets
in the network map) is in `08-relay-coordinator.md`.

Sources (relative to the snapshot root): `core/relayproto/relayproto.go`, `core/api/api.go`,
`relay/engine/{engine,limit,usage,sync}.go`, `relay/cmd/relay/main.go`, `client/relaynet/
{relaynet,paths,magicsock,forwarder}.go`, `client/daemon/{apply,wiring,paths,sync}.go`,
`server/coord/netmap.go`, `server/ca/ca.go`. Tests: `core/relayproto/relayproto_test.go`,
`relay/engine/{engine,budget,revoke,bindcheck,limits,serves,small}_test.go`,
`client/relaynet/{frames,magicsock,paths,paths_traffic,relaynet,register,punch2,held}_test.go`.
Deterministic frame vectors: [`vectors/relayproto/`](vectors/relayproto/) (§16).

**v0.3.x changed this protocol incompatibly** (upstream findings #17, #18, #19 and the punch key
leak): the wire version is now **2** (`"SR" 0x02`), every UDP frame between node and relay carries
a counter and a session MAC in **both** directions, punch probes are authenticated, and frames that
fail authentication are dropped without an answer. Version-1 (v0.2.x) nodes and relays and
version-2 (v0.3.x and later) ones ignore each other's frames entirely (§13).

**v0.5.8 extended version 2 compatibly.** Three frame types were added (BindCheck `0x12`, BindAck
`0x13`, Punch2 `0x32`), the registration gained capability lists (`caps`), a ticket bundle may
name the one relay it is for, and a relay may be limited to tranches. Each addition is used only
with a party known to understand it: a node and a relay agree per registration (§5.6), two nodes
go by the client version the map reports (§10.1). A receiver ignores a frame type it does not
know (`core/relayproto/relayproto.go:20-23`). §13.1 says what each combination of versions does.

**v0.5.11 changed no frame and no byte layout.** What changed is behaviour: two nodes go by the
map's per-peer `caps` when it carries them (§10.1); a relay accepts previous ticket keys during
a rotation and drops registrations under retired ones, refuses a bundle older than one it
registered for the same key, answers Denied when the destination's newer bundle omits the
sender, optionally refuses bundles that name no relay (§5.3, §8.2); it charges UDP frames to
their session before their source address and counts the daily share per owner (§8.4, §9); and
the kernel-datapath client checks whom a relayed datagram belongs to (§11.6). §13.2 covers the
version combinations.

---

## 1. Overview (informative)

- A relay is an enrolled node of the built-in `relay` tranche. It has a node identity certificate
  `<name>.relay.<mesh_domain>` and is **not** a mesh peer (no mesh IP, no WireGuard peers).
- Each client keeps one **mutually authenticated TLS connection** to every relay in its network
  map. The first message on that connection is a JSON **registration** carrying the client's
  coordinator-signed **ticket bundle** (from v0.5.8 a bundle made for that relay, §5.7) and the
  capabilities it understands; the relay answers with a **session id**, a **session MAC key** and
  the capabilities it will use.
- Data then flows either over **UDP** or, when UDP does not work, over the same **TLS stream**.
  Over UDP every frame in either direction (Bind, Keepalive, BindCheck, Data node → relay;
  Deliver, Status, BindAck relay → node) carries a per-session, per-direction **counter** and a
  **MAC** with the session key, checked against a sliding **replay window**. On the TLS stream
  frames carry neither: TLS already authenticates the hop.
- The relay sends deliveries over UDP to the address a node **bound**. In a `bind-check` session
  (v0.5.8) an address is used only after the node has echoed, from that address, a nonce the
  relay sent there (§6.5); in other sessions the source of an authenticated Bind is taken as it
  comes (§6.1).
- The relay forwards only **opaque** payloads on two channels: WireGuard datagrams (channel 1) and
  PQ PSK exchange messages (channel 2, framing in `06-pq-psk.md`). Both are also authenticated end
  to end.
- The relay answers unauthenticated **Echo** requests (STUN-like, padded so the reply is never
  larger than the request) so clients learn their public UDP mapping, and enforces a **daily
  egress cap**, a **per-owner share** of it (per node up to v0.5.10) and a **per-node rate**.
- Clients punch holes to each other with **Punch/Punch2** probes and **PunchAck** answers sent
  directly between nodes (never via the relay), MAC'd with a key derived from the two peers'
  WireGuard keys. Punch2 (v0.5.8) names the sender by a per-pair tag instead of its key and
  carries a timestamp.

All relayproto UDP datagrams and stream frames start with the 3-byte magic `"SR" 0x02`, which
cannot be confused with a WireGuard message (first byte 1..4) or a PQ exchange frame (`"SQ"`), so
all three share one UDP socket (`core/relayproto/relayproto.go:16-18,41-45`, test
`TestDistinctFromOtherProtocols`).

---

## 2. Constants

| Name | Value | Meaning | Source |
|---|---|---|---|
| `Magic` | `0x53 0x52 0x02` (`"SR"`, version 2) | starts every frame | `core/relayproto/relayproto.go:45` |
| header length | 4 | magic (3) + type (1) | `core/relayproto/relayproto.go:90` |
| `KeyLen` | 32 | WireGuard (X25519) public key | `core/relayproto/relayproto.go:85` |
| `SessionLen` | 16 | session id | `core/relayproto/relayproto.go:86` |
| `MACLen` | 16 | truncated HMAC-SHA-256 | `core/relayproto/relayproto.go:87` |
| `TxIDLen` | 12 | echo/punch transaction id | `core/relayproto/relayproto.go:88` |
| `CounterLen` | 8 | frame counter (uint64 BE) | `core/relayproto/relayproto.go:89` |
| `NonceLen` | 8 | bind nonce (v0.5.8) | `core/relayproto/relayproto.go:243` |
| `echoPad` | 19 | zero bytes padding an Echo to the largest EchoReply | `core/relayproto/relayproto.go:117` |
| `bindPad` | 4 | zero bytes padding a BindCheck to the largest BindAck (v0.5.8) | `core/relayproto/relayproto.go:246` |
| `PunchTagLen` / `punchPad` | 8 / 4 | Punch2 tag; zero bytes padding a Punch2 (v0.5.8) | `core/relayproto/relayproto.go:599,602` |
| `PunchEpoch` | 1 h | how long a punch tag stays the same (v0.5.8) | `core/relayproto/relayproto.go:594` |
| `PunchWindow` | 2 min | how far a Punch2's time may be from the receiver's clock (v0.5.8) | `core/relayproto/relayproto.go:597` |
| `replayBits` | 1024 | replay window size (counters) | `core/relayproto/relayproto.go:351` |
| `MaxPayload` | 1500 | max forwarded payload bytes | `core/relayproto/relayproto.go:93` |
| `MaxStreamFrame` | 4096 | max stream frame (after registration) | `core/relayproto/relayproto.go:706` |
| `TCPKeepAlive` | idle 45 s, interval 45 s, 4 probes | TCP keep-alive both ends set on the node ↔ relay connection (v0.5.8; Go's default probes every 15 s) | `core/relayproto/relayproto.go:68`, `relay/engine/engine.go:739-741`, `client/relaynet/relaynet.go:513` |
| `maxRegisterFrame` (relay) | 65535 | max registration message | `relay/engine/engine.go:53` |
| session MAC key length | 32 | random bytes | `relay/engine/engine.go:646,653`, `client/relaynet/relaynet.go:582` |
| `BindFresh` (relay) | 60 s | a UDP binding is used this long after the Bind/Keepalive/BindCheck that last set or confirmed it | `relay/engine/engine.go:44` |
| `handshakeTimeout` (relay) | 3 s | TCP accept → TLS handshake done | `relay/engine/engine.go:47` |
| `registerTimeout` (relay) | 5 s | handshake done → registration read and reply written | `relay/engine/engine.go:48` |
| `streamQueue` (relay) | 512 frames | per-connection delivery backlog | `relay/engine/engine.go:56` |
| `writeTimeout` (relay) | 10 s | per stream write | `relay/engine/engine.go:57` |
| `maxPreHandshake` / `maxPerSource` / `maxPerSite` (relay) | 256 / 8 / 32 | connections before the handshake completes: total / per source (IPv4 address or IPv6 /64) / per IPv6 /48 (v0.5.8) | `relay/engine/engine.go:68-70` |
| `acceptRate`/`acceptBurst` (relay) | 4/s, 32 | new TCP connections per source (v0.5.8) | `relay/engine/engine.go:77` |
| `acceptSiteRate`/`acceptSiteBurst` (relay) | 16/s, 128 | new TCP connections per IPv6 /48 (v0.5.8) | `relay/engine/engine.go:78` |
| `maxConns` / `maxConnsPerNode` (relay) | 4096 / 4 | connections with a verified node certificate: total / per node id | `relay/engine/engine.go:61-62` |
| `DefaultNodeShare` (relay) | 0.25 | part of the daily cap the nodes of one owner may use together (env `RELAY_NODE_SHARE`; per node up to v0.5.10) | `relay/engine/engine.go:80-82` |
| `DefaultNodeRate` (relay) | 12 500 000 B/s | egress one node may cause (100 Mbit/s); bucket `max(2 000 000, rate/4)` = 3 125 000 B | `relay/engine/engine.go:85-86,295` |
| `sourceRate`/`sourceBurst` (relay) | 20 000/s, 20 000 | UDP datagrams per source (IPv4 address or IPv6 /64). From v0.5.11 only datagrams that name no live session, fail its MAC (or are checked while their session's failures are over pace), and Echo from sources that are not a fresh binding; up to v0.5.10 every datagram, before any MAC | `relay/engine/engine.go:88-93` |
| `sessionRate`/`sessionBurst` (relay) | 20 000/s, 20 000 | UDP frames per session that name it (v0.5.11, §8.4) | `relay/engine/engine.go:94-97` |
| `failRate`/`failBurst` (relay) | 50/s, 100 | UDP frames per session that name it and fail its MAC; beyond this pace frames naming it are checked only within their source's budget (v0.5.11, §8.4) | `relay/engine/engine.go:98` |
| `echoRate`/`echoBurst` (relay) | 10/s, 20 | Echo answers per source, and per bound registration | `relay/engine/engine.go:99` |
| `echoAllRate`/`echoAllBurst` (relay) | 100/s, 200 | Echo answers of the whole relay to sources that are not a fresh binding (v0.5.8) | `relay/engine/engine.go:103` |
| `statusRate`/`statusBurst` (relay) | 20/s, 20 | Status frames per node, UDP and stream together (stream included from v0.5.8) | `relay/engine/engine.go:105` |
| `bindRate`/`bindBurst` (relay) | 2/s, 10 | BindAck answers per node (v0.5.8) | `relay/engine/engine.go:108` |
| `maxLimited` / `srcBuckets` (relay) | 65 536 / 16 384 | buckets per per-node limiter table / size of each per-source table | `relay/engine/engine.go:111-112` |
| relay maintenance tick | 5 s | sweep expired registrations + flush usage | `relay/engine/engine.go:554` |
| UDP receive buffer (relay) | 2048 bytes | longer datagrams are truncated (and then fail the MAC); the longest valid frame is 1577 | `relay/engine/engine.go:1034` |
| `keepaliveEvery` (client) | 20 s | one beat to every relay: BindCheck, or Bind + Echo | `client/relaynet/relaynet.go:39` |
| `udpFresh` (client) | 60 s | UDP path usable this long after an EchoReply or BindAck | `client/relaynet/relaynet.go:40` |
| `dialTimeout` (client) | 10 s | resolve+dial+TLS (shared by up to `maxDialAddrs` = 4 addresses); also registration deadline | `client/relaynet/relaynet.go:41-42` |
| reconnect backoff (client) | 2 s doubling to `maxBackoff` 60 s; back to 2 s only after a registration that lasted `minSession` = 1 min | per relay object | `client/relaynet/relaynet.go:43,80-84,443-469` |
| `minReregister` (client) | 1 min | a registration is not renewed for its expiry sooner than this after it was made (v0.5.8) | `client/relaynet/relaynet.go:81,717-719` |
| `unreachableFor` (client) | 5 s | after NotRegistered/Denied for a dst | `client/relaynet/relaynet.go:44` |
| `statusWindow` / `maxTracked` (client) | 10 s / 4096 | a NotRegistered/Denied counts only for a dst a frame went to within this window; per-relay table bound (v0.5.7) | `client/relaynet/relaynet.go:48-49` |
| `heardFor` (client) | 2 min | how long a relay's delivery from, or answer about, a peer is remembered (v0.5.8) | `client/relaynet/relaynet.go:52` |
| `maxExhausted` (client) | 25 h | upper bound on a LimitReached exclusion | `client/relaynet/relaynet.go:55` |
| `sendQueue` (client) | 256 frames | frames waiting for a relay's TLS writer; more are dropped (v0.5.7) | `client/relaynet/relaynet.go:58` |
| `stallHold` / `maxStallHold` / `stallForget` (client) | 1 min / 15 min / 1 h | a relay whose stream write timed out is ranked after the others this long, doubling (v0.5.7) | `client/relaynet/relaynet.go:62-64` |
| `maxRebinds` (client) | 3 | extra BindChecks per beat after an unconfirmed BindAck (v0.5.8) | `client/relaynet/relaynet.go:68` |
| re-register lead (client) | 30 s before `RelayRegistered.Expires`, or at half the registered bundle's life when a newer bundle waits | | `client/relaynet/relaynet.go:709-734` |
| re-register retry (client) | 5 s doubling to 60 s, after a failed re-registration, while the old one serves | | `client/relaynet/relaynet.go:790` |
| stream write deadline (client) | 5 s | per frame on TLS, in the writer goroutine | `client/relaynet/relaynet.go:73,660` |
| `handshakeLive` (client) | 150 s | a WG handshake this recent = path works | `client/relaynet/paths.go:22` |
| `tryDirectFor` (client) | 5 s | per direct candidate (without traffic counters, §11.5) | `client/relaynet/paths.go:23` |
| `tryRelayFor` (client) | 15 s | on relay before retrying direct; length of a pass-over round | `client/relaynet/paths.go:24` |
| `maxDirectTries` / `maxProbeCands` (client) | 4 / 8 | candidates walked / punched towards per peer | `client/relaynet/paths.go:25-26` |
| `punchHold` (client) | 15 s | relayed packets keep a fresh punched endpoint | `client/relaynet/paths.go:27` |
| `relayAvoidFor` / `maxRelayAvoid` / `passOverAfter` (client) | 10 min / 1 h / 3 | a relay passed over for a peer after 3 silent rounds (§11.4) | `client/relaynet/paths.go:31-33` |
| `answerWait` / `idleAfter` / `trickle` (client) | 3 s / 12 s / 8 s | traffic-based path selection (§11.7) | `client/relaynet/paths.go:41-47` |
| `quietProven` / `quietOther` (client) | 20 s / 13 s | unanswered sends before an endpoint with a session is given up (§11.7) | `client/relaynet/paths.go:58-59` |
| `probeSteps` / `probeBusy` (client) | 30 s, 1 min, 2 min, 5 min / 1 min | waits between punch rounds; the most between rounds while traffic is relayed | `client/relaynet/paths.go:73,75` |
| `copyFor` (client) | 1 s | relayed datagrams are also sent to a direct candidate this long (§11.8) | `client/relaynet/paths.go:922` |
| path evaluation (client) | every 1 s while data passes, else event-driven (§11.5) | `pathLoop` | `client/daemon/paths.go:46-56,193-241` |
| PunchAck pacing (client) | 1/s burst 16 per peer; 2/s burst 16 per source; 1024 sources | (v0.5.8) | `client/relaynet/magicsock.go:21-25` |
| probe/echo bookkeeping expiry | 30 s (probes), 20 s (echoes) | | `client/relaynet/magicsock.go:430-434`, `client/relaynet/relaynet.go:906-910` |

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

`IsFrame(b)` is true iff `len(b) > 4` and bytes 0..2 equal the magic (`core/relayproto/relayproto.go:99-101`); a
4-byte frame (header only) is **not** a frame, and neither is any frame with version byte `0x01`
(v0.2.x).

### 3.1 Frame types

| Type | Name | Direction | Transport | Authenticated by |
|---|---|---|---|---|
| `0x01` | Echo | node → relay | UDP | nothing |
| `0x02` | EchoReply | relay → node | UDP | nothing (matched by txid and source address) |
| `0x10` | Bind | node → relay | UDP | counter + session MAC |
| `0x11` | Keepalive | node → relay | UDP | counter + session MAC |
| `0x12` | BindCheck (v0.5.8) | node → relay | UDP, `bind-check` sessions only | counter + session MAC |
| `0x13` | BindAck (v0.5.8) | relay → node | UDP only, `bind-check` sessions only | counter + session MAC (as Deliver) |
| `0x20` | Data | node → relay | UDP (session + counter + MAC) or TLS stream (none) | MAC on UDP; TLS on stream |
| `0x21` | Deliver | relay → node | UDP (counter + MAC) or TLS stream (none) | MAC with the **receiving** node's session key on UDP; TLS on stream |
| `0x22` | Status | relay → node | UDP (counter + MAC) or TLS stream (none) | as Deliver |
| `0x30` | Punch | node → node | UDP | punch MAC (§3.10) |
| `0x31` | PunchAck | node → node | UDP | punch MAC (§3.10) |
| `0x32` | Punch2 (v0.5.8) | node → node | UDP | punch MAC, tag, time (§3.14) |

(`core/relayproto/relayproto.go:48-61`.) A relay and a client MUST ignore a frame whose type they do not handle;
it is never an error and never closes a connection (`relay/engine/engine.go:1133-1198,915-917`,
`client/relaynet/relaynet.go:986-1031`).

Channels (Data/Deliver): `0x01` = WireGuard datagram, `0x02` = PQ exchange message
(`core/relayproto/relayproto.go:71-74`). Any other channel value makes a Data frame malformed.

Status codes (`core/relayproto/relayproto.go:77-82`): `1` LimitReached, `2` NotRegistered, `3` Denied,
`4` BadSession (semantics in §7).

### 3.2 Address encoding (`AddrPort`)

Used in EchoReply, BindAck and PunchAck (`core/relayproto/relayproto.go:726-762`):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | family: `4` or `6` |
| 1 | 4 or 16 | address bytes |
| 5 or 17 | 2 | port (uint16 BE) |

Total 7 bytes (IPv4) or 19 bytes (IPv6). The writer MUST unmap IPv4-mapped IPv6 addresses
(`::ffff:a.b.c.d`) and encode them as family 4. Any family byte other than 4/6, or a short
buffer, is malformed. The EchoReply parser ignores trailing bytes after the address; the BindAck
and PunchAck parsers require the address to end exactly where the MAC begins.

### 3.3 MAC

`MAC(key, msg) = HMAC-SHA-256(key, msg)[0:16]` (`core/relayproto/relayproto.go:163-167`). For a sealed frame,
`msg` is **every byte before the MAC**, including magic, type and counter. The MAC is appended as
the last 16 bytes. Verification MUST be constant-time (`hmac.Equal`, `core/relayproto/relayproto.go:306-312`).
For node ↔ relay frames `key` is the 32-byte session MAC key from `RelayRegistered.key`; for
punch frames it is the pair's punch key (§3.10).

### 3.4 Echo (`0x01`) — exactly 35 bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 12 | txid (random) |
| 16 | 19 | zero padding (`echoPad`); the relay does not check the padding's content |

A relay MUST ignore an Echo whose length is not exactly 35 (`core/relayproto/relayproto.go:120-138`). The padding
makes the Echo as large as the largest EchoReply, so a spoofed Echo cannot be amplified.

### 3.5 EchoReply (`0x02`) — 23 (IPv4) or 35 (IPv6) bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 12 | txid (copied from the Echo) |
| 16 | 7 / 19 | observed source `AddrPort` of the Echo, as the relay saw it (§3.2) |

Parser requires `len ≥ 16` and a valid address (`core/relayproto/relayproto.go:141-148`). EchoReply has no MAC.

### 3.6 Bind (`0x10`) and Keepalive (`0x11`) — exactly 44 bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 16 | session id |
| 20 | 8 | counter (node → relay) |
| 28 | 16 | MAC over bytes 0..27 |

(`core/relayproto/relayproto.go:201-215`.) The relay requires the length to be exactly 44 (`relay/engine/engine.go:1135`).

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

`SessionOf` (`core/relayproto/relayproto.go:292-303`) reads session id and counter of a UDP Bind, Keepalive,
BindCheck or Data of at least 44 bytes (any other type names no session); `ParseData`
(`core/relayproto/relayproto.go:323-345`) rejects: wrong type; (UDP) body shorter than 40 (session + counter +
MAC); body shorter than 33 after stripping; payload longer than 1500; channel not 1/2. A
zero-length payload is valid. The builder (`Data(..., key=nil, ...)`) emits the stream form;
there is no flag in the frame saying which form it is — the transport decides.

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

The client parser (`core/relayproto/relayproto.go:427-439,511-524`) on UDP requires `len ≥ 4 + 8 + 16`, a valid
MAC, then body `≥ 33` and payload ≤ 1500; on the stream it requires body `≥ 33` and payload
≤ 1500. It does **not** validate the channel; the daemon ignores channels other than 1/2
(`client/daemon/wiring.go:304-325`).

### 3.9 Status (`0x22`)

UDP form, exactly 69 bytes; stream form, exactly 45 bytes:

| Offset (UDP) | Offset (stream) | Size | Field |
|---|---|---|---|
| 4 | — | 8 | counter (relay → node) |
| 12 | 4 | 1 | code (1..4) |
| 13 | 5 | 32 | dst the refused Data frame was for |
| 45 | 37 | 8 | resume_at: uint64 BE Unix seconds; `0` = none |
| 53 | — | 16 | MAC over bytes 0..52 (receiving node's session key) |

(`core/relayproto/relayproto.go:528-558`.) A parser MUST require the body (after counter and MAC on UDP) to be
exactly 41 bytes. The v0.5.12 parser treats a `resume_at` of 0 **or ≥ 2⁶²** as "none"
(`core/relayproto/relayproto.go:554-556`).

### 3.10 Punch (`0x30`) — exactly 64 bytes; PunchAck (`0x31`) — 39 or 51 bytes

```
punch_key = HKDF-SHA256(ikm  = X25519(own WireGuard private key, peer WireGuard public key),
                        salt = min(WG_a, WG_b) ‖ max(WG_a, WG_b),   # the two public keys, bytewise order
                        info = "subspace-punch",                   # 14 bytes
                        L    = 32)
```

(`core/relayproto/relayproto.go:641-663`.) Both peers derive the same key; `PunchKey` fails (and the peer is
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
| 4 | 12 | txid (copied from the Punch or Punch2) |
| 16 | 7 / 19 | observed source `AddrPort` of the probe (§3.2) |
| 23 / 35 | 16 | MAC over all preceding bytes with `punch_key` |

(`core/relayproto/relayproto.go:667-701`.) `ParsePunch` requires exactly 64 bytes; `ParsePunchAck` requires
`len ≥ 32` and the address to fill the space before the MAC exactly. A PunchAck names **no key**
(the prober knows whom it probed from the txid) and is never larger than the probe. Compared with
v0.2.x, Punch gained the MAC and PunchAck lost the responder's key. PunchAck is also the answer
to Punch2 (§3.14); its format did not change in v0.5.8.

Punch still names the sender's WireGuard key in clear and its MAC covers no time, so a captured
Punch stays valid for as long as the pair's keys last. From v0.5.8 it is sent only to peers not
known to be on v0.5.8 or later, and answered only from such peers (§10.1).

### 3.11 TLS stream framing

On the TLS connection every message — the JSON registration, the JSON reply, and every relayproto
frame afterwards — is framed as:

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | length L (uint16 BE) of what follows |
| 2 | L | message |

(`core/relayproto/relayproto.go:716-722`.) `L = 0` is invalid. Limits:

- registration request (node → relay): the relay accepts `1 ≤ L ≤ 65535` (`relay/engine/engine.go:53,873`);
- every later frame in **either direction**: `1 ≤ L ≤ 4096` (`MaxStreamFrame`). The relay
  (`relay/engine/engine.go:908`, `relay/engine/engine.go:947-961`) and client (`client/relaynet/relaynet.go:812-824`) treat a violation as
  fatal and close the connection. The client also reads the **registration reply** with the 4096
  limit (`client/relaynet/relaynet.go:571-572`).

A sender MUST NOT frame a message of 0 or more than 65535 bytes. From v0.5.8 the framing function
refuses it (`ErrTooLong`, `core/relayproto/relayproto.go:716-719`; test `TestAppendStreamLength`), and a client
whose registration would exceed 65535 bytes (well over a thousand peers: each ticket dst costs
about 63 bytes after double base64) fails that registration attempt locally instead of sending
it (`client/relaynet/relaynet.go:560-566`). **Interop note:** clients up to v0.5.7 wrote the length as
`uint16(len(b))` without checking, so such a registration reached the relay as a corrupt frame
followed by bytes read as further frames.

### 3.12 Counters and the replay window

Node ↔ relay UDP frames carry a **counter** (`u64` BE) per session and per direction
(`core/relayproto/relayproto.go:150-160,396-406`):

- **node → relay** (Bind, Keepalive, BindCheck, Data): the client keeps one counter per
  registration, set to 0 when the registration is installed and incremented before each frame, so
  the first UDP frame of a registration carries 1 (normally the Bind or BindCheck sent right after
  registering). All four frame types share it (`client/relaynet/relaynet.go:623,831-854,881-885,1186-1190`).
- **relay → node** (Deliver, Status, BindAck over UDP): the relay keeps one counter per
  registration (`reg.tx`), incremented for each Deliver, Status or BindAck it sends to that node
  over UDP (`relay/engine/engine.go:245,1169-1170,1189-1190,1256-1257`); the first frame carries 1. The node
  checks all three against **one** window.

A receiver MUST verify the MAC **first** and only then pass the counter to a sliding window of
1024 (`Replay.Accept`, `core/relayproto/relayproto.go:364-391`, modelled on RFC 6479 / WireGuard):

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
`client/relaynet/relaynet.go:623,1036-1043`). Counter 0 is never used.

An implementation's window MUST terminate for every counter value, including 2⁶⁴−1. **Interop
note:** in v0.5.0 and v0.5.1 (and possibly later releases before the fix, which arrived in the
untagged v0.5.2–v0.5.5 range: upstream commit 03b1c92) the loop clearing `(last, ctr]` never
ended when `ctr = 2⁶⁴−1` (the loop variable wrapped), so one authenticated frame with that
counter hung the receiver (`core/relayproto/relayproto.go:372-379`; test
`TestReplayLastCounter`; vector §16). A sender MUST NOT use counter 2⁶⁴−1 toward a peer or
relay that may run such a release, which in practice means never wrapping (2⁶⁴ frames).

The same window type is used, per peer, for the time values of Punch2 probes (§10.1).

### 3.13 BindCheck (`0x12`) — exactly 56 bytes; BindAck (`0x13`) — 44 or 56 bytes (v0.5.8)

Used only in a session whose registration agreed on `bind-check` (§5.6); semantics in §6.5.

BindCheck (node → relay, UDP):

| Offset | Size | Field |
|---|---|---|
| 4 | 16 | session id |
| 20 | 8 | counter (node → relay, the session's one counter, §3.12) |
| 28 | 8 | nonce: the nonce of the relay's last BindAck in this session; all zero before the first |
| 36 | 4 | zero padding (`bindPad`); not checked by the relay beyond the MAC |
| 40 | 16 | MAC over bytes 0..39, session key |

BindAck (relay → node, UDP only):

| Offset | Size | Field |
|---|---|---|
| 4 | 8 | counter (relay → node, shared with Deliver and Status) |
| 12 | 1 | flags: bit 0 (`0x01`, `BindConfirmed`) = the BindCheck this answers confirmed the binding; other bits are not defined and a client MUST ignore them |
| 13 | 8 | nonce the next BindCheck must echo (random, fresh in every BindAck) |
| 21 | 7 / 19 | observed source `AddrPort` of the BindCheck (§3.2) |
| 28 / 40 | 16 | MAC over all preceding bytes, session key |

(`core/relayproto/relayproto.go:217-268,478-507`; tests `TestBindCheck`, vectors §16.) `ParseBindCheck` requires
exactly 56 bytes. `ParseBindAck` requires a session key (there is no stream form), a valid MAC,
a body of at least 9 bytes after counter and before the MAC, and the address to end exactly where
the MAC begins. The padding makes a BindCheck as large as the largest BindAck, so the relay never
sends more than it received toward an address not yet confirmed.

### 3.14 Punch2 (`0x32`) — exactly 52 bytes (v0.5.8)

| Offset | Size | Field |
|---|---|---|
| 4 | 8 | tag: stands for the sender (below) |
| 12 | 8 | time: the sender's clock, Unix **milliseconds**, uint64 BE |
| 20 | 12 | txid (random) |
| 32 | 4 | zero padding |
| 36 | 16 | MAC over bytes 0..35 with `punch_key` (§3.10) |

```
epoch = floor(unix_seconds / 3600)                                   # uint64
tag   = HMAC-SHA-256(punch_key, "subspace-punch-tag" ‖ u64be(epoch) ‖ sender's WireGuard public key)[0:8]
```

(`core/relayproto/relayproto.go:573-637`; `"subspace-punch-tag"` is 18 bytes; test `TestPunch2`, vectors §16.)
`punch_key` is the pair's key of §3.10, so only the two peers can compute or recognise the tag,
and it changes every hour. `ParsePunch2` requires exactly 52 bytes. The receiver finds the sender
by the tag, then checks the MAC with that pair's key, then the time (§10.1). The answer is a
PunchAck (§3.10). The 4 padding bytes make the probe (52) at least as large as the largest
PunchAck (51).

---

## 4. UDP vs stream: what may be sent where

| Frame | Over UDP | Over the TLS stream |
|---|---|---|
| Echo / EchoReply | yes | no (relay ignores non-Data on the stream) |
| Bind / Keepalive | yes | no |
| BindCheck / BindAck | yes (`bind-check` sessions) | no (a client ignores a BindAck on the stream, `client/relaynet/relaynet.go:1021-1024`) |
| Data | UDP form (§3.7) | stream form (§3.7) |
| Deliver | UDP form, to the dst's bound UDP address | stream form |
| Status | UDP form, to the source address of the refused datagram | stream form, for Data received on the stream |
| Punch / Punch2 / PunchAck | node ↔ node only | no |

A relay MUST ignore every node→relay stream frame that is not a well-formed stream-form Data
frame (`relay/engine/engine.go:907-921`), without closing the connection. A relay MUST silently ignore UDP
datagrams that are not frames, whose type it does not handle, or that fail authentication
(`relay/engine/engine.go:1063-1199`). A client MUST drop UDP Deliver/Status/BindAck frames that fail the MAC or
the replay window (`client/relaynet/relaynet.go:987-1043`).

---

## 5. TLS connection and registration

### 5.1 TLS

- Transport: TCP to the relay's `tls` endpoint (`api.RelayEndpoint{transport:"tls"}`).
- **TLS 1.3 only** on both sides (`relay/engine/engine.go:334`, `client/relaynet/relaynet.go:515`).
- **Server name (v0.5.8).** The client MUST send the SNI extension with `api.Relay.identity`
  (`<name>.relay.<mesh_domain>`; `client/relaynet/relaynet.go:524`). A v0.5.8 or later relay presents its
  certificate, and sends its request for the client's (which names the mesh root), only when the
  ClientHello's server name equals one of its leaf certificate's DNS names (compared in lower
  case, one trailing dot ignored); otherwise the handshake fails before either is sent
  (`relay/engine/engine.go:337-355`; test `TestCertificateOnlyByName`). Relays up to v0.5.7 answered any name.
- Relay server certificate: its node identity certificate chain (leaf + relay-tranche
  intermediate). The client MUST verify it against the **pinned mesh root** (from enrollment) as
  the only root and MUST verify the DNS name equals `api.Relay.identity`. **New in v0.3.x:** the
  client then refuses the connection if the relay leaf's serial (lower-case hex, no leading
  zeros) is in the current map's `revoked_serials` (`client/relaynet/relaynet.go:514-525`,
  `client/daemon/wiring.go:253-260`; test `TestRevokedRelayRefused`). Standard Go verification
  also requires the serverAuth EKU (see `01-pki.md`).
- Client certificate: the node identity certificate chain (leaf + tranche intermediate)
  (`client/daemon/wiring.go:261-269`). The relay MUST require it and verify it against its pinned
  root only (`tls.RequireAndVerifyClientCert`, `ClientCAs` = root; `relay/engine/engine.go:332-336`), which in
  Go also requires the clientAuth EKU. The relay then extracts the identity with
  `api.ParseIdentity` (subject `O=subspace node`, `serialNumber` = node id, `OU=owner=…`,
  `OU=tranche=…`; `core/api/api.go:606-622`). If that fails the relay closes the connection
  **without any reply** (`relay/engine/engine.go:862-866`).
- Revocation (**new in v0.3.x**): the relay refuses a registration whose client certificate serial
  is in the `revoked_serials` it got from the coordinator (`08` §4.3) with `certificate revoked`
  (§5.3 check 7), and drops live registrations whose serial becomes revoked (§5.5). It does not
  consult node status. From v0.5.8 it consults the certificate's **tranche id** when the
  coordinator gave it a `serves` list (§5.7). Any non-revoked node certificate chaining to the
  root (including another relay's) can open a connection; it can register only with tickets whose
  `src_node` is its own node id.
- **Connection budgets (relay, new in v0.3.x, upstream finding #18; changed in v0.5.6 and
  v0.5.8;** `relay/engine/engine.go:716-845`, tests `TestPreHandshakeBudget`, `TestConnectionBudgets`,
  `TestAcceptPaced`, `TestPreHandshakeEvictionIsFair`):
  1. On TCP accept the relay computes the connection's **source** (the IPv4 address, or the IPv6
     /64; IPv4-mapped addresses unmapped) and, for IPv6, its **site** (the /48)
     (`relay/engine/limit.go:137-157`). It closes the TCP connection at once, without TLS, if (a) the source
     already holds 8 pre-handshake slots or the site 32, or (b) the source is over its pace of
     new connections (4/s, burst 32) or the site over its (16/s, burst 128) (v0.5.8).
  2. Otherwise the connection takes a slot of the **pre-handshake budget** (256 in total). If all
     256 are in use, the relay first closes one connection still in its handshake to make room:
     the oldest one of the source that holds the most slots (`relay/engine/engine.go:776-788`). (v0.5.6 closed
     the oldest one overall; up to v0.5.5 the new connection was refused instead, so whoever held
     256 idle connects open locked every node out of registering.)
  3. The TLS handshake must complete within **3 s** of the start of the connection's handler
     (`relay/engine/engine.go:851`); the pre-handshake slot is released when the handshake ends, successfully
     or not.
  4. With a verified certificate and parsable identity the connection takes a slot of the **main
     budget**: at most 4096 in total and **4 per node id**. If either is full the relay closes the
     connection without any reply (`relay/engine/engine.go:867-870`). Four per node lets a client hold its old
     registration while it registers new tickets on a second connection (§11.2).
  5. From then the registration must be read and the reply written within **5 s**
     (`relay/engine/engine.go:872`).
- The relay's accept loop survives errors other than its listener being closed (v0.5.8,
  `relay/engine/engine.go:716-733`); informative.
- The client uses a 10 s deadline for DNS resolution + TCP connect + TLS handshake, then a
  separate 10 s deadline for writing the registration and reading the reply
  (`client/relaynet/relaynet.go:490-492,567`). From v0.5.8 it tries up to **4** of the addresses the `tls` host
  resolves to, in order, sharing what is left of the 10 s equally among those not yet tried
  (`client/relaynet/relaynet.go:530-546`; test `TestDialsEveryAddress`); up to v0.5.7 only the first address was
  dialled.

### 5.2 Registration request (node → relay)

Immediately after the handshake the client MUST send exactly one stream-framed (§3.11) JSON
object `api.RelayRegister` (`core/api/api.go:379-384`):

| JSON name | Type | Encoding | Required | Meaning |
|---|---|---|---|---|
| `tickets` | object | `SignedTickets` | yes | a bundle from the client's current network map, byte-for-byte: `NetMap.relay_tickets[<relay name>]` when the map has one for this relay, else `NetMap.tickets` (§5.7) |
| `tickets.payload` | string | std base64 (padded) of the JSON `Tickets` bytes | yes | signed bytes |
| `tickets.sig` | string | std base64 of a 64-byte Ed25519 signature | yes | signature over the raw payload bytes |
| `caps` | array of string | omitted when empty | no | (v0.5.8) relay protocol capabilities this node understands (§5.6). v0.5.8–v0.5.12 clients always send `["bind-check"]` (`client/relaynet/relaynet.go:560`) |

The client MUST send the `payload` bytes exactly as received from the coordinator (the signature
covers those bytes, not a re-encoding). The relay parses with Go `encoding/json` (unknown fields
ignored; field names matched case-insensitively), so a relay up to v0.5.7 ignores `caps`.

If the relay cannot read this first frame (EOF, the 5 s deadline, `L = 0` or `L` > 65535), it
closes the connection **without a reply** (`relay/engine/engine.go:873-876`). Only the JSON parse failure of a
frame that was read gets the `malformed registration` reply (§5.3 check 0).

`Tickets` (the decoded payload, `core/api/api.go:344-353`):

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `src_node` | string | node id | the node the bundle was issued to |
| `src_key` | string | std base64 of 32 bytes | its WireGuard public key |
| `dsts` | array of string | std base64 of 32-byte keys; `[]` when empty | keys it may send to |
| `issued` | string | RFC 3339 (Go `time.Time`, UTC, nanoseconds) | clients use it for the half-life rule of §11.2; from v0.5.11 relays compare it between bundles of one key (§5.3 check 9, §8.2) |
| `expires` | string | RFC 3339 | end of validity (= map `lease_expires`) |
| `relay` | string | node id; omitted when empty | (v0.5.8) the node id of the one relay this bundle is for; absent/empty = any relay |

Example registration (inside the 2-byte length prefix; the keys inside the payload and the
signature are abbreviated, so this example does not verify):

```json
{"tickets":{"payload":"eyJzcmNfbm9kZSI6Im4xIiwic3JjX2tleSI6IkFBQUEuLi4iLCJkc3RzIjpbIkJCQkIuLi4iXSwiaXNzdWVkIjoiMjAyNi0xMS0yMFQwMzowMDowMFoiLCJleHBpcmVzIjoiMjAyNi0xMS0yMVQwMzowMDowMFoifQ==","sig":"q2Vm...64 bytes base64...=="},"caps":["bind-check"]}
```

### 5.3 Ticket validation (relay)

The relay MUST perform these checks, in this order, and refuse the registration at the first
failure with the given `error` string (`relay/engine/engine.go:605-694`):

| # | Check | Error string |
|---|---|---|
| 0 | the request JSON parses | `malformed registration` (`relay/engine/engine.go:881-882`) |
| 1 | the relay has a ticket public key (from coordinator sync or its cache) | `relay has no ticket key yet` |
| 2 | `Ed25519.Verify(k, payload, sig)` succeeds **and** the payload parses as `Tickets` JSON, for `k` the current ticket key or (v0.5.11) one of the `previous_ticket_keys` of the relay's configuration, tried in that order; keys must be exactly 32 bytes | `bad ticket signature` |
| 3 | `tickets.src_node == node id of the TLS client certificate` | `tickets are for another node` |
| 3a | (v0.5.8) `tickets.relay` is empty **or** equals the node id of the relay's own certificate | `tickets are for another relay` |
| 3b | (v0.5.11) `tickets.relay` is not empty, if the relay runs with `RELAY_REFUSE_ANY_RELAY_TICKETS=true` (Go `strconv.ParseBool`, default `false`, an unparsable value refuses to start; `relay/cmd/relay/main.go:223-228`) | `tickets name no relay; update the client` |
| 4 | `now < tickets.expires` (relay clock) | `tickets expired` |
| 5 | `len(src_key) == 32` | `malformed tickets` |
| 6 | `src_key` is not on the denylist | `denied` |
| 7 | the client certificate's serial is not in `revoked_serials` (**new in v0.3.x**) | `certificate revoked` |
| 8 | (v0.5.8) the relay's `serves` list is empty **or** contains the tranche id of the client certificate (`OU=tranche=…`) | `this relay doesn't serve the node's tranche` |
| 8a | (v0.5.11) the key the bundle verified under is still accepted (a configuration applied since check 2 may have retired it) | `bad ticket signature` |
| 9 | (v0.5.11) no bundle for the same `src_key` with a later `issued` has been registered at this relay and is still unexpired | `tickets are older than ones already registered; use the newest` |

Notes:
- The signature is plain Ed25519 over the raw `payload` bytes, with **no context prefix**
  (unlike the network map, which uses `"subspace-netmap-v1\x00"`; `server/ca/ca.go:596-606`,
  `core/api/api.go:246,362-374`).
- **What binds the ticket to the connection is check 3** (`src_node` = certificate node id), and
  from v0.5.8 check 3a binds it to the relay. The relay does not know node WireGuard keys;
  `src_key` is taken from the ticket and becomes the registration's key. Up to v0.5.10 `issued`
  was not checked. `dsts` entries that are not 32 bytes are silently skipped
  (`relay/engine/engine.go:647-651`).
- **Newest bundle per key (v0.5.11).** A relay remembers, per `src_key`, the `issued` and
  `expires` of the newest bundle it registered (kept until that bundle expires, even after the
  registration ends; swept with the registrations) and refuses an older one (check 9). A bundle
  with the same `issued` passes. The coordinator issues a new bundle when the node's peers change,
  and the newer bundle may allow less; without the check a node could go on registering the old
  one until it expired (`relay/engine/engine.go:179-181,537-541,680-690`). A v0.5.8 or later
  client registers a newer bundle as soon as it differs and never returns to an older one
  (§11.2), so it never meets this refusal; a client MUST NOT register a bundle older than one it
  has registered at the same relay.
- Check 3a compares with the node id in the certificate the relay currently serves with
  (`relay/engine/engine.go:194-216,613-616`). A relay up to v0.5.7 does not know the `relay` field and accepts
  a bundle made for another relay (§13.1).
- **Ticket keys (v0.5.11).** The relay keeps the current ticket key and the coordinator's
  `previous_ticket_keys` (`08` §4.3: retired keys still accepted while a rotation overlaps). A
  registration remembers the key its bundle verified under; when a configuration is applied that
  accepts that key no longer, the registration is dropped and its TLS connection closed, and the
  node registers again with the bundle of its new map (`relay/engine/engine.go:380-449`). Up to
  v0.5.10 the relay kept one key, and a registration made under an older key stayed valid until it
  expired. A v0.5.10 or older relay ignores `previous_ticket_keys` (so during a rotation it refuses
  bundles under the previous key, and keeps old registrations).
- The `enabled` flag is **not** checked at registration: a disabled relay still accepts
  registrations (and answers Echo) but refuses Data with `Denied` (§8.2, `08` §7).

### 5.4 Registration reply (relay → node)

The relay MUST answer with one stream-framed JSON `api.RelayRegistered`
(`core/api/api.go:398-406`):

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `session` | string / null | std base64 of 16 bytes | session id (`null` on error) |
| `key` | string / null | std base64 of 32 bytes | session MAC key (`null` on error) |
| `expires` | string | RFC 3339 | = `tickets.expires`; `"0001-01-01T00:00:00Z"` on error |
| `error` | string | omitempty | non-empty means refused |
| `caps` | array of string | omitted when empty | (v0.5.8) the capabilities from the request that the relay will use with this session (§5.6) |

Success example (a v0.5.8 or later relay answering a client that listed `bind-check`):

```json
{"session":"q83vEjRWeJCrze8SNFZ4kA==","key":"3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","expires":"2026-11-21T03:00:00Z","caps":["bind-check"]}
```

Refusal example (the relay then closes the connection, `relay/engine/engine.go:886-893`):

```json
{"session":null,"key":null,"expires":"0001-01-01T00:00:00Z","error":"certificate revoked"}
```

A client MUST treat a non-empty `error` as refusal, and MUST treat `session` ≠ 16 bytes or `key`
≠ 32 bytes as a malformed answer (`client/relaynet/relaynet.go:579-584`). After a successful reply both sides
clear the deadline and the connection carries relayproto frames (§3.11) until either side closes
it. If writing the reply fails, the relay drops the new registration (`relay/engine/engine.go:894-901`).

The relay MUST NOT write any relayproto frame on the stream before the registration reply: the
client parses the first frame it reads as `RelayRegistered` JSON. (v0.5.12 makes the registration
visible to forwarding before writing the reply, so Deliver frames for the new registration may be
queued meanwhile; its stream writer starts only after the reply is written, `relay/engine/engine.go:691-700,
894-904`.) The registration's UDP session is likewise live before the reply, so a Bind or
BindCheck that overtakes the reply is accepted.

### 5.5 Session id, key and lifetime

- The relay MUST generate the 16-byte session id and the 32-byte MAC key from a CSPRNG for every
  successful registration (`relay/engine/engine.go:652-653`). Both counters (§3.12) start fresh with it.
- A registration is keyed by `src_key`. **The newest registration for a key wins**: an existing
  registration for the same key is removed and its TLS connection closed (`relay/engine/engine.go:691-700`);
  its session id stops working at once (its UDP frames are then silently dropped, §6.1).
- A registration ends when: its TLS connection closes (`relay/engine/engine.go:905,938-943`); its tickets
  expire (`now ≥ expires`; swept every 5 s, `relay/engine/engine.go:527-549`, and checked on every use,
  `relay/engine/engine.go:1120,1228,1234`); it is superseded; its key becomes denylisted; its client
  certificate serial becomes revoked; (v0.5.8) the relay's `serves` list stops including its
  tranche; or (v0.5.11) the ticket key its bundle verified under is no longer accepted (all
  dropped at once on config apply, `relay/engine/engine.go:413-431`; tests
  `TestRevokedCertificates`, `TestServes`).
- The relay holds no state for a node after the registration ends, except egress accounting
  (§9), kept per owner (v0.5.11; per node id before) for the cap day, and (v0.5.11) the `issued`
  time of the key's newest bundle until that bundle expires.

### 5.6 Capabilities (v0.5.8)

`RelayRegister.caps` lists the optional relay protocol features the node understands;
`RelayRegistered.caps` lists those of them the relay will use **with that session**
(`core/api/api.go:379-406`). Exactly one capability exists in v0.5.8–v0.5.12:

| Name | Meaning |
|---|---|
| `bind-check` | UDP bindings are confirmed before use: the node sends BindCheck instead of Bind/Keepalive, the relay answers each with a BindAck, and delivers over UDP only to an address that echoed its nonce (§6.5). The BindAck's observed address replaces the unauthenticated Echo for this session |

Rules:

- A relay MUST list in its reply only capabilities that the request listed and that it will
  apply; it MUST ignore names it does not know. A v0.5.8 or later relay grants `bind-check` to
  every session that asks for it (`relay/engine/engine.go:656-660`).
- A client MUST use a capability's frames and rules for a session **iff** the reply for that
  session lists it (`client/relaynet/relaynet.go:626-629`), and MUST ignore names it did not ask for or does not
  know. The agreement is per registration: a re-registration negotiates again, and the bind
  nonce starts again at all zero.
- A relay or node that predates v0.5.8 neither sends nor echoes `caps`; the session then runs as
  in v0.5.7 (Bind + Echo, §6.1–6.3).

### 5.7 Per-relay tickets and served tranches (v0.5.8)

Coordinator side in `08` §5 and §6; map fields in
`04` §7.1–§7.2. What binds relay and client:

- **Per-relay bundles.** A v0.5.8 or later coordinator sends, next to `NetMap.tickets`, a map
  `NetMap.relay_tickets` from relay **name** to a `SignedTickets` whose `relay` field is that
  relay's node id and whose `dsts` are only the peers in tranches that relay serves
  (`core/api/api.go:308-319`, `server/coord/netmap.go:92-119,242-283`). A client MUST register at
  a relay with that relay's bundle when the map has one, else with `NetMap.tickets`; a relay for
  which the map has neither is not connected to (`client/relaynet/relaynet.go:238-287`; test
  `TestPerRelayTickets`). The purpose: a relay learns no more of a node's peers than it may
  carry traffic for, and a bundle is of no use at another relay (check 3a).
- **Served tranches, relay side.** A relay whose configuration from the coordinator carries a
  non-empty `serves` (tranche **ids**) MUST refuse (check 8), and drop when the list changes
  (§5.5), registrations of nodes whose certificate tranche id is not listed
  (`relay/engine/engine.go:380-451`). An empty list means every tranche.
- **Served tranches, client side.** `api.Relay.serves` in the map lists the tranche **names** a
  relay serves (empty = all; `core/api/api.go:323-333`). From v0.5.11 it lists only those of
  them the node sees — its own tranche and the tranches of peers the map names — so it is
  non-empty whenever the relay's list is, and never names a tranche foreign to the map
  (`server/coord/netmap.go:265-271`); the relay's own configuration (`08`) has the full list. A client MUST NOT choose a relay for a
  peer when (a) the relay's `serves` is non-empty, the peer's tranche (`api.Peer.tranche`) is
  known and it is not listed, or (b) the bundle the client registered at that relay parsed and
  does not list the peer's key in `dsts` (`client/relaynet/relaynet.go:1232-1242`,
  `client/daemon/apply.go:390-392,433-438`; test `TestUsableServes`). The relay would answer
  every such frame with Denied, having learned whom the node talks to. A peer whose tranche the
  map does not give (a reply-only peer from v0.5.8, see `04`) passes test (a).

---

## 6. UDP binding, Keepalive and Echo

### 6.1 Bind / Keepalive semantics (relay)

On a UDP Bind or Keepalive the relay (`relay/engine/engine.go:1089-1150`):

1. requires a known session id, the registration not expired, a valid MAC with that session's
   key, then length exactly 44; **otherwise it drops the datagram silently** (v0.2.x answered
   BadSession). The counter is passed to the session's replay window (§3.12) and a frame it
   rejects is dropped;
2. if the session did **not** agree on `bind-check`, the relay was **not** started with
   `RELAY_REQUIRE_BIND_CHECK=true` (§6.5), and the counter is greater than the counter of the
   Bind/Keepalive that last set the binding: sets the registration's UDP binding to the
   datagram's source address (IPv4-mapped addresses unmapped) and `lastSeen = now`. A delayed,
   reordered Bind from an old address cannot take the binding back.

Bind and Keepalive are **processed identically**; the distinction is advisory. A binding is
**fresh** while `now − lastSeen < 60 s` (`BindFresh`). The relay sends deliveries to a node's UDP
binding only while it is fresh (§8).

In a `bind-check` session a relay MUST NOT let a Bind or Keepalive set or refresh the binding
(the counter is still consumed); see §6.5.

**Interop note (security):** a Bind proves the session, not that its source address wants the
traffic. In a session without `bind-check` (every session with a node up to v0.5.7, or one that
does not list the capability) the relay delivers to whatever source address an authenticated
Bind came from, unless the operator set `RELAY_REQUIRE_BIND_CHECK`.

### 6.2 Client binding behaviour

- In a session **without** `bind-check` a client MUST send **Bind** to the relay's UDP endpoint
  immediately after registering (and after every re-registration) and then every 20 s while
  registered (`client/relaynet/relaynet.go:749,799,831-861,893-920`). In a session **with** `bind-check` it MUST
  send BindCheck instead (§6.5) and MUST NOT rely on Bind or Keepalive.
- **Interop note:** the v0.5.12 client never sends `Keepalive` (`0x11`); without `bind-check` it
  repeats `Bind` every 20 s, each with the next counter. Relays MUST accept both. docs/relay.md
  says "Bind + Keepalive"; v0.5.12 sends Bind only.
- Bind/BindCheck is sent from the socket whose NAT mapping should receive deliveries: the
  WireGuard socket on the userspace datapath; the relay manager's own ephemeral UDP socket on the
  kernel datapath (§11.6).
- **Which UDP address (v0.5.8).** The client resolves the `udp` endpoint's host and uses, for a
  TLS connection that reached address T: T itself if the `udp` host also resolves to it, else
  the first resolved address of T's family, else the first resolved address (unmapped). Before
  any TLS connection succeeded it uses the first resolved address. When the address changes,
  what was learned at the old one (UDP works, RTT, mapping) is discarded
  (`client/relaynet/relaynet.go:497-510,550-552,592-614`). Up to v0.5.7 the first resolved address was always
  used.

### 6.3 Echo / EchoReply

- A relay MUST answer a well-formed Echo (exactly 35 bytes) with an EchoReply carrying the same
  txid and the source address the Echo arrived from, sent to that address, **subject to rate
  limits** (`relay/engine/engine.go:1070-1088`; tests `TestEcho`, `TestEchoBudget`): if its source
  address and port is the fresh UDP binding of a registration, it takes from that
  registration's own Echo bucket (10/s, burst 20) only; otherwise from the per-source budget
  (20 000/s, burst 20 000), the per-source Echo budget (10/s, burst 20) **and** the relay-wide
  Echo budget (100/s, burst 200) (v0.5.8). Beyond any of them it is dropped silently. (Up to
  v0.5.10 an Echo from a bound address also took from its source's budget, so a flood from a
  forged copy of that address could starve the node's own answers.)
  Echo needs no registration, works while the relay is disabled, and is **not** counted against
  the cap.
- A client sends an Echo with a fresh random txid to each relay's UDP endpoint right after
  registering and every 20 s (as soon as the UDP endpoint resolved, **whether or not it is
  registered**), except while it holds a registration with `bind-check` at that relay, when it
  sends none (`client/relaynet/relaynet.go:831-861`). It remembers `(txid → relay, send time)`; entries older
  than 20 s are discarded on the next tick (`client/relaynet/relaynet.go:906-910`).
- On an EchoReply matching an outstanding txid the client (`client/relaynet/relaynet.go:935-958`):
  1. MUST ignore it unless its source address and port equal the UDP address of the relay the
     Echo went to (compared unmapped) (v0.5.8; test `TestEchoReplyFromRelayOnly`). Up to v0.5.7
     EchoReplies were matched by txid only;
  2. in a registered `bind-check` session, learns **nothing** from it (the BindAck is the
     authenticated source of the same facts);
  3. otherwise records `udpOK = now`, `rtt = now − sent`, `mapped = observed address`.
  EchoReplies are not authenticated.

### 6.4 NAT classification (client)

`Manager.Mapped()` (`client/relaynet/relaynet.go:1316-1353`): over all relays that have reported a mapping, collect
the distinct mapped `AddrPort`s and the relays' UDP host IPs. Result:

| Condition (in order) | `nat` |
|---|---|
| fewer than 2 distinct relay host IPs, or fewer than 2 relays with a mapping | `unknown` |
| exactly one distinct mapping | `endpoint-independent` |
| otherwise (mappings differ in address or port) | `symmetric` |

The mappings and classification are reported to the coordinator in `SyncRequest.mapped` and
`SyncRequest.nat` **only on the userspace datapath** (`client/daemon/sync.go:168-170`); on the
kernel datapath the echo socket is not the WireGuard socket, so both fields are omitted. v0.5.12
never reports `none`. A mapping comes from an EchoReply (§6.3) or, in a `bind-check` session,
from the `observed` address of an authenticated BindAck (§6.5). Once learned it is kept until
the relay object is replaced (when the relay's name, identity or endpoints change or it leaves
the map; new tickets, priority or `serves` alone do not replace it, §11.2) or the relay's UDP
address changes (§6.2). **Coordinator (new in v0.3.x):** a coordinator offers a node's reported
mappings to its peers as direct candidates when the node reports `nat = endpoint-independent`;
from v0.5.8 an IPv4 mapping only if it is on the address the node's syncs come from, and from
v0.5.11 an IPv6 mapping only if it is in the /64 of the sync address or of an endpoint the node
reports (`04-netmap-and-policy.md`; `server/coord/netmap.go:436-457`, `server/coord/coord.go:146-182`).

### 6.5 Confirmed bindings (`bind-check`, v0.5.8)

Upstream findings #100 and #36. In a session that agreed on `bind-check` (§5.6):

**Relay** (`relay/engine/engine.go:1149-1175`, `relay/engine/engine.go:588-601`; tests `TestBindCheckConfirms`,
`TestBindCheckSpoofedAddress`, `TestBindCheckMoveAndFreshness`, `TestBindAckPaced`). Per
registration it keeps one *pending* pair `(address, nonce)`: where its last BindAck went and the
nonce that BindAck carried. On a UDP BindCheck it MUST:

1. authenticate it as any node → relay frame (known session, not expired, valid MAC), require
   length exactly 56, and pass the counter to the replay window; failures are dropped silently;
2. ignore it (counter consumed, no answer) unless the session agreed on `bind-check`, its
   counter is greater than that of the last Bind/Keepalive/BindCheck acted on, and the node is
   within its BindAck pace (2/s, burst 10, per node id);
3. **confirm** iff the datagram's source address and port equal the pending address, its nonce
   equals the pending nonce, and that nonce is not all zero. Confirming sets the registration's
   UDP binding to that source and `lastSeen = now`;
4. in every case not ignored in step 2: set pending address = the datagram's source, draw a
   fresh random 8-byte pending nonce, and send a BindAck to that source with the next relay →
   node counter, `flags` = `0x01` iff step 3 confirmed, the new nonce, and the source address as
   `observed`.

The relay MUST deliver over UDP only to a confirmed binding and only while it is fresh (60 s
after the BindCheck that last confirmed it); until then, and after, it uses the TLS stream (§8).
A binding confirmed earlier stays in use, while fresh, when BindChecks arrive from another
address that is not yet confirmed. Nonces MUST come from a CSPRNG.

**Client** (`client/relaynet/relaynet.go:831-891,1021-1030`; tests `TestBindCheckSession`, `TestRebindBounded`):

1. On every beat (right after registering, then every 20 s) it sends one BindCheck carrying the
   nonce of the last BindAck of **this registration** (all zero before the first) and the next
   counter, and no Bind and no Echo.
2. It accepts a BindAck only over UDP, from the relay's UDP address, with a valid MAC under the
   current session key and a counter the relay → node window accepts (§7). It then stores the
   nonce, records `udpOK = now`, `mapped = observed`, `rtt = now − time the last BindCheck was
   sent` — whether or not the flag says confirmed: an authenticated BindAck shows that UDP works
   in both directions.
3. If the flag does **not** say confirmed, it sends the next BindCheck at once, with the nonce
   just received, at most **3** such extra BindChecks per beat. (The first BindCheck of a
   session, one from a new address, and one whose BindAck was lost all confirm nothing; the
   normal start is therefore BindCheck(0) → BindAck(unconfirmed, n₁) → BindCheck(n₁) →
   BindAck(confirmed, n₂), and each later beat BindCheck(nₖ) → BindAck(confirmed, nₖ₊₁).)

A client MUST send a confirming BindCheck at least every 60 s to keep UDP deliveries (upstream:
20 s), and MUST send it from the socket on which it wants deliveries.

**`RELAY_REQUIRE_BIND_CHECK`** (relay, v0.5.8; `relay/cmd/relay/main.go:217-222`,
`relay/engine/engine.go:128-135,1144`; test `TestRequireBindCheck`): environment variable parsed with Go's
`strconv.ParseBool` (default `false`; an unparsable value refuses to start). When true, a session
**without** `bind-check` gets no UDP binding at all: its Bind/Keepalive are ignored and its
deliveries go on its TLS stream; its UDP Data is still accepted. Operators SHOULD turn it on
once no node older than v0.5.8 (and no third-party client without `bind-check`) remains;
until then such sessions keep the unchecked binding of §6.1.

---

## 7. Status codes

| Code | Name | Sent by relay when | resume_at | Client reaction (`client/relaynet/relaynet.go:1010-1020,1046-1077`) |
|---|---|---|---|---|
| 1 | LimitReached | forwarding would exceed the daily cap (or cap = 0), or the daily share of the sending node's owner (§9; the node's own share up to v0.5.10) | when the counter next resets (§9) | mark relay exhausted until `min(resume_at, now + 25 h)`; excluded from `Usable` |
| 2 | NotRegistered | dst has no live registration on this relay | 0 | if believed (below): mark dst unreachable via this relay for **5 s** |
| 3 | Denied | relay disabled; src or dst denylisted; dst ∉ sender's ticket `dsts`; (v0.5.11) dst's registered bundle is newer than the sender's and doesn't list the sender (§8.2) | 0 | if believed (below): mark dst unreachable via this relay for 5 s |
| 4 | BadSession | an authenticated Data frame whose registration was superseded or expired by the time it is forwarded | 0 | clear `udpOK` (fall back to TLS), drop the registration and close the TLS connection to re-register |

The `dst` field is always the refused Data frame's dst. Statuses are sent **only in answer to an
authenticated Data frame** (UDP frames that passed MAC and replay checks, or stream Data). A relay
MUST NOT answer a frame that fails authentication (unknown session, bad MAC, replayed or
too-old counter, wrong length, expired registration) — v0.2.x answered those with BadSession to an
unauthenticated source; v0.3.x and later drop them silently (`relay/engine/engine.go:1059-1062,1089-1133`; test
`TestBadSession`). Over UDP, BadSession can therefore only arise from a race (the registration
superseded or expired between authentication and forwarding); on the stream it arises for Data
still arriving on a superseded connection.

A relay MUST NOT send a Status on success, for malformed frames (after authentication), for
frames dropped by the per-node rate limit (§8.4), for queue-full drops, or for Echo. UDP Status
frames go to the source address of the refused datagram, are MAC'd with the **sender's** session
key and carry the relay's next relay→node counter for that registration (`relay/engine/engine.go:1186-1197`).
Stream Status frames go on the connection that carried the refused Data (`relay/engine/engine.go:922-934`).
Both are limited, **from one bucket**, to 20/s (burst 20) per node id; a Status over that budget
is not sent (and consumes no counter). **Changed in v0.5.8** (upstream finding #95; test
`TestStreamStatusPaced`): up to v0.5.7 stream Status frames were not rate limited. A client MUST
NOT depend on receiving one Status per refused frame.

A client matches a UDP Deliver/Status/BindAck to a relay by comparing the datagram's source with
each relay's UDP address (IPv4-mapped unmapped) and ignores it if none matches
(`client/relaynet/relaynet.go:959-980`); it then requires a valid MAC under that relay's **current** session key
and a counter its replay window accepts (`client/relaynet/relaynet.go:987-1043`; test
`TestSpoofedRelayFramesDropped`). A relay MUST therefore send every UDP EchoReply, Deliver,
Status and BindAck **from the address and port of its advertised `udp` endpoint** (v0.5.12 writes
everything through its single listening socket, `relay/engine/engine.go:1050-1057`). **Interop note:** v0.5.12
binds the wildcard address (`:41900`); on a multihomed host the kernel may pick a different
source address for replies than the one the `udp` endpoint resolves to; clients then silently
drop every UDP Deliver, Status, BindAck and (from v0.5.8) EchoReply. With a v0.5.8 client the
relay's UDP path then never comes up (no `udpOK`, no confirmed binding) and everything runs on
the TLS stream; with an older client whose Binds keep the binding fresh, traffic relayed to it
is lost. Operators SHOULD bind the advertised address (`--udp ADDR:PORT`).

**Which Statuses a client believes (v0.5.7, upstream findings #34, #35;**
`client/relaynet/relaynet.go:1015-1019,1056-1068,1080-1110`; test `TestStatusFloodBounded`**).** A client MUST
ignore a NotRegistered or Denied unless (a) `dst` is one of its current peers and (b) it sent a
frame for `dst` to that relay within the last 10 s. It keeps at most 4096 marked destinations per
relay (expired entries are pruned first; if the table is still full the Status is ignored). A
relay could otherwise make a node keep an entry per frame it sends, for keys the node never
talks to. LimitReached and BadSession are acted on whatever their `dst`.

**Interop note:** a v0.5.12 client reacts to **any** authenticated BadSession (UDP or stream),
whatever its `dst`, by closing its TLS connection; it reconnects after its per-relay back-off
(§11.2).

**Interop note:** a LimitReached whose `resume_at` is 0 (or ≥ 2⁶²) sets the exhaustion time to
"none", so it excludes the relay for no time at all (`client/relaynet/relaynet.go:1050-1055`). Relays MUST send
the time the counter resets.

---

## 8. Forwarding

### 8.1 Accepting Data

- **UDP Data** (`relay/engine/engine.go:1089-1133,1176-1198`): the relay authenticates the datagram
  (session known, registration not expired, MAC valid) within the budgets of §8.4 — from v0.5.11
  the session's own budget for a frame naming a live session, the per-source budget otherwise;
  up to v0.5.10 the per-source budget for every datagram, before the lookup — then parses it
  (§3.7; a malformed frame is dropped silently) and passes its counter to the window; any
  failure → silently dropped. The source address of a Data datagram is **not**
  checked against, and does not update, the binding.
- **Stream Data** (`relay/engine/engine.go:907-935`): parsed in stream form; malformed → ignored. The sender is
  the registration of that connection.

### 8.2 Decision order (`relay/engine/engine.go:1226-1260`)

For a Data frame from registration `src` to key `dst`, the relay MUST evaluate, under one lock:

1. `src` is no longer the current registration for its key, or `now ≥ src.expires` →
   **BadSession**.
2. relay not enabled, **or** `src.key` denylisted, **or** `dst` denylisted, **or** `dst` ∉
   `src`'s ticket `dsts` → **Denied**. (Coordinator tickets include reply-only peers, so peer
   sets in bundles are mutual.)
3. no registration for `dst`, or it has expired → **NotRegistered**.
3a. (v0.5.11) `dst`'s registered bundle was issued **after** `src`'s (`issued`, §5.2) and does not
   list `src.key` in its `dsts` → **Denied**. Peer sets are mutual: the pair has left the policy,
   and the sender's bundle is out of date. A pair removed from the policy therefore stops at the
   relay as soon as either side registers its new bundle, not when the other side's old one
   expires (`relay/engine/engine.go:1237-1243`). Up to v0.5.10 only the sender's tickets were
   consulted. A client receiving this Denied treats it as any Denied (§7).
4. If `dst` has a valid UDP binding and `now − dst.lastSeen < 60 s`: the frame is a UDP Deliver
   of `61 + len(payload)` bytes; charge that many bytes (§8.4 order); if the rate limit refuses →
   drop silently; if the share or the cap refuses → **LimitReached**; else increment `dst.tx`
   and send `Deliver(dst session key, dst.tx, src.key, channel, payload)` to the binding. (In a
   `bind-check` session the binding is by construction a confirmed one, §6.5.)
5. Otherwise (no fresh binding): the frame is a stream Deliver; charge `2 + 37 + len(payload)`
   bytes; same refusals; else enqueue on `dst`'s TLS stream. If the stream's 512-frame queue is
   full or closed, the frame is dropped and the charge **refunded** (cap and share; the
   rate-limit tokens are not returned); no Status is sent (`relay/engine/engine.go:1268-1292`).

The relay MUST forward payload and channel byte unmodified and MUST NOT forward to a destination
other than `dst`. A node may send to itself only if its own key is in its tickets (the coordinator
never includes it).

(Informative: from v0.5.8 the decision and the counter are taken under the relay's lock and the
Deliver's MAC is computed and the datagram written after it is released; counters are still
unique per session.)

### 8.3 Delivery path choice

The delivery path is chosen per frame, by the **destination's** binding freshness only, regardless
of how the source sent. A client MUST therefore accept Deliver frames both on UDP (at the
address it bound) and on its TLS stream. A client MUST drop deliveries whose `src` is not one of
its current peers (**new in v0.3.x**, upstream finding #19; `client/relaynet/relaynet.go:1006`,
`client/daemon/wiring.go:273`; test `TestUnknownSourceDropped`).

### 8.4 Rate limits (relay, new in v0.3.x)

Per frame, `takeLocked` (`relay/engine/engine.go:1297-1316`) applies, in this order:

1. **Per-node rate:** a token bucket per sending node id, refilled at `NodeRate` bytes/s
   (default 12 500 000) with capacity `max(2 000 000, NodeRate/4)` (default 3 125 000). A frame
   whose size exceeds the tokens left is **dropped silently** (no Status, nothing counted), like
   congestion. `NodeRate` is not configurable from the command line or environment in v0.5.12.
2. **Per-owner share (v0.5.11; per node before):** if `NodeShare < 1`, the bytes today of all
   nodes with the sender's owner (the `owner=` of the node certificate; a certificate without an
   owner counts on its own node id) plus this frame may not exceed `floor(cap × NodeShare)`;
   otherwise → **LimitReached**, and `cap_reached_total` is incremented. `NodeShare` comes from
   `RELAY_NODE_SHARE` (default `25%`, §9). Byte counts are kept in memory per owner, reset at
   the cap-day boundary and lost on restart (`relay/engine/engine.go:257-265,1297-1324`). Up to
   v0.5.10 each node had a share of its own, so one member with several nodes could take several
   shares.
3. **Daily cap** (§9) → **LimitReached**.

Other limits:

- **UDP frames are charged to their session first (v0.5.11).** A datagram is looked up by the
  session it names before anything is charged (`relay/engine/engine.go:1089-1133`):
  - one that names no live session (unknown, expired, or no session field) takes a token from
    its source's budget (IPv4 address or IPv6 /64; 20 000/s, burst 20 000) and is dropped;
  - one that names a live session takes from that session's frame budget (20 000/s, burst
    20 000). While the session's MAC failures are within their pace (50/s, burst 100) that is
    all; while they are beyond it (someone who knows the session id sending junk under it), the
    frame must also find a token in its source's budget;
  - a frame that then fails the MAC returns its session token, takes from the session's failure
    budget and (if it didn't already) from its source's budget, and is dropped silently.

  Up to v0.5.10 every UDP datagram took from its source's budget before the lookup, so a flood
  from a forged copy of a node's address took the node's own frames away. A node that keeps to
  the relay's other limits never meets the session budgets;
- Echo as in §6.3;
- per node id: Status 20/s (burst 20) over UDP and stream together (§7); BindAck 2/s (burst 10)
  (§6.5);
- connection budgets and the pace of new connections (§5.1); the 512-frame per-stream queue; the
  10 s stream write timeout (a stalled reader's connection is closed, `relay/engine/engine.go:1001-1014`); frame
  size limits.

Limiter tables (`relay/engine/limit.go:11-133`; test `TestSourceLimiterCantFill`): the per-node tables hold at
most 65 536 keys; a new key arriving when the table is full (after pruning buckets that have
refilled, at most once a second) is refused. **Changed in v0.5.8** (upstream finding #59): the
per-**source** limiters (all UDP, Echo, new connections per source and per /48) are fixed tables
of 16 384 buckets indexed by a keyed hash of the source, so they cannot fill and shut out sources
not yet seen; sources that hash alike share a bucket. Up to v0.5.7 they were bounded maps, and a
full one dropped every datagram from a new source.

---

## 9. Daily egress cap and per-owner share (relay)

Source: `relay/engine/usage.go`, `relay/engine/engine.go:304-319,506-570,1297-1324`.

- **Configuration:** `RELAY_DAILY_CAP` (default `1GB`), `RELAY_NODE_SHARE` (default `25%`) and
  `RELAY_DAY_UTC_OFFSET` (default `+09:00`), parsed at start
  (`relay/cmd/relay/main.go:204-216`).
  - Cap grammar: trim, upper-case; optional suffix `TB`(10¹²) `GB`(10⁹) `MB`(10⁶) `KB`(10³) `B`(1)
    (decimal units); the number is a base-10 unsigned integer or a non-negative float (result
    truncated); spaces between number and unit allowed (`"2 kb"` = 2000). `0` refuses all
    relaying. Overflow (> about 1.8×10¹⁹) is an error, and from v0.5.11 so are `NaN` and
    infinities, which `strconv.ParseFloat` accepts (`relay/engine/usage.go:19-47`).
  - Share grammar (`relay/cmd/relay/main.go:522-537`): trim; a number with an optional `%` suffix
    (`25%` = 0.25, `0.25` = 0.25); MUST be `> 0` and `≤ 1` (else the relay refuses to start;
    from v0.5.11 `NaN` is refused too — before, it passed the check). `100%` / `1` disables the
    per-owner limit.
  - Offset grammar: `Z` or `UTC`, or `±HH`, `±HHMM`, `±HH:MM` with `HH ≤ 14`, `MM ≤ 59`. Fixed
    offsets only; IANA zone names are rejected (`relay/engine/usage.go:51-77`).
- **What counts:** only bytes the relay sends in **Deliver** frames: the whole UDP Deliver frame
  (`len(Deliver)` = 61 + payload since v0.3.x; IP/UDP headers not counted), and `2 + len(Deliver)`
  = 39 + payload for the stream (length prefix included; TLS overhead not counted). Echo replies,
  Status frames, BindAcks, registration replies and refused frames do not count. Bytes are
  charged when the frame is planned for the UDP socket or the stream queue; a failed UDP write,
  or a queued stream frame whose connection later fails, is **not** refunded (only a full or
  closed queue at enqueue time is, §8.2). The same bytes count toward the share of the sending
  node's owner (§8.4).
- **Admission:** a frame is sent only if `bytes_today + size ≤ cap` (the relay never exceeds the
  cap) and the node's share allows it (§8.4). Otherwise the relay sends **LimitReached** with
  `resume_at` = when the counter next resets, as Unix seconds: the next `00:00` in the configured
  offset (e.g. offset `+09:00`, refused at `2026-11-20T10:00Z` → `resume_at =
  2026-11-20T15:00:00Z`; test `TestCap`), or the end of the counter's day if that is later (see
  "Day boundary"), and increments `cap_reached_total` by one **per refused frame** (cap or share;
  test `TestNodeShare`).
- **Day boundary:** the cap day is the calendar date (`YYYY-MM-DD`) of `now` in the fixed offset.
  When the clock is in a later day than the stored one (checked on every charge, flush, snapshot
  and sync request), the counter and all per-node counts reset to 0 (cap_reached_total is
  cumulative and never resets) (`relay/engine/usage.go:138-173`, `relay/engine/engine.go:308-311`). **Changed in v0.5.8
  (the cap day only moves forward;** `relay/engine/usage.go:109-173`; test `TestCapDayNeverGoesBack`**):** while
  the clock is *before* the stored day (it stepped back across a midnight, or was wrong at a
  restart), bytes keep counting against the stored day and the counter resets only when the
  clock has passed that day; the relay logs this once. Up to v0.5.7 any difference of date
  started a new day with an empty counter, so a clock stepping back gave a fresh cap.
  **Changed in v0.5.11** (`relay/engine/usage.go:96-101,145-155`, `relay/engine/engine.go:315-317`):
  the stored day is believed only while its start is at most one day after the clock. A day
  further ahead came from a clock that was wrong (bad RTC, wrong NTP answer) and would have left
  one day's cap for every day until the clock caught up: the counter is moved to the clock's day,
  **keeping the bytes counted so far**, and the relay logs it. The systemd unit `relay install`
  writes starts after, and wants, `time-sync.target` (v0.5.11; `relay/cmd/relay/install.go:34-35`).
- **Warning (informative):** a log line once per day when bytes reach 80 % of the cap.
- **Persistence:** `usage.json` = `{"day","bytes","cap_reached_total"}` in the state directory,
  written atomically (temp file, fsync, rename, directory fsync) **every 5 s if changed** and on
  shutdown; loaded at start, so a restart within the same day resumes the counter (test
  `TestUsagePersistsAcrossRestart`). Up to 5 s of counting can be lost on a crash. Per-node counts
  are not persisted.
- The usage is reported to the coordinator with every relay sync (`08` §4).

---

## 10. Hole punching (node ↔ node)

Source: `client/relaynet/magicsock.go`, `client/relaynet/paths.go:1091-1146`,
`client/daemon/paths.go:243-269`.

- Only the **userspace datapath** punches: its WireGuard socket is wrapped by `relaynet.Sock`,
  which demultiplexes relayproto frames (magic) from WireGuard and answers probes. **New in
  v0.3.x:** a Linux node with no public address on any interface uses the userspace datapath by
  default so that it can punch (`client/daemon/daemon.go:1591-1603`; `-kernel` overrides; see
  `05-datapath.md`).
- Every control frame's source address is **unmapped** (`::ffff:a.b.c.d` → `a.b.c.d`) before it is
  used (`client/relaynet/magicsock.go:225-228`). This fixes the v0.2.1 hazard "IPv4 hole punching doesn't complete
  on the userspace datapath" (upstream commit fd38d8d; test `TestPunchConfirmsOnDualStackSocket`).
- **Virtual sources are dropped (v0.5.8, upstream finding #57).** A datagram arriving on the
  socket whose source address is inside `fd73:7562:7370::/48` (§11.6) MUST be dropped before any
  other handling: only what a relay delivered may carry such a source inside the daemon
  (`client/relaynet/magicsock.go:201-209`; test `TestSockDropsVirtualSources`).
- **Responder, Punch (`0x30`):** a node receiving a well-formed Punch (exactly 64 bytes) on its
  WireGuard socket MUST answer only if `from` is one of its **current peers**, that peer is
  **not** known to be on v0.5.8 or later (§10.1), and the MAC verifies under
  `punch_key(own key, from)`; it then sends, to the datagram's (unmapped) source address,
  `PunchAck(txid = the Punch's txid, observed = that source address)` MAC'd with the same key,
  subject to the pacing of §10.1 (`client/relaynet/magicsock.go:230-243,309-350`). Anything else gets **no
  answer** (test `TestPunchAuthenticated`), so a scanner learns nothing, not even the node's
  WireGuard key.
- **Responder, Punch2 (`0x32`):** §10.1.
- **Prober:** for every peer in relay mode whose next round is due (§10.1), the node sends one
  probe with a fresh random txid from its WireGuard socket to each of up to **8** of that peer's
  direct candidates (`client/daemon/paths.go:258-267`, `client/relaynet/paths.go:1122-1146`,
  `client/relaynet/magicsock.go:427-468`): Punch2 if the peer is known to be on v0.5.8 or later, else Punch with
  `from` = its own WireGuard key. Outstanding probes older than 30 s are forgotten. (Up to v0.5.7:
  a round every 30 s, to at most 4 candidates.)
- **Confirmation:** a PunchAck counts only if its txid matches an outstanding probe, its (unmapped)
  source address equals the address probed, and its MAC verifies under the probed peer's punch
  key (`client/relaynet/magicsock.go:278-298`; test `TestForgedPunchAckIgnored`). Then the probe is forgotten and
  the candidate is recorded as **confirmed** for that peer (only if the peer is still in relay
  mode). The `observed` field of PunchAck is not used by v0.5.12.
- Kernel-datapath nodes neither send nor answer probes (the kernel owns their WireGuard socket
  and drops non-WireGuard datagrams); from v0.5.8 they look for direct paths by other means
  (§11.8). Nodes older than v0.2.0 do not answer Punch either; v0.2.x nodes speak relayproto
  version 1 and neither side answers the other's probes (§13).

### 10.1 Punch2: tagged probes, pacing and backoff (v0.5.8)

Upstream finding #58 (a Punch names the sender's static key on every network it crosses and can
be replayed for as long as the keys last).

**Which form (`client/daemon/apply.go:100-132,389`, `client/relaynet/magicsock.go:230-243,440-466`; tests
`TestProbeFormFollowsThePeer`, `TestPunchFormsInterop`, `TestPeerCapsChooseForms`).** A peer is
*known to speak Punch2*:

- **v0.5.11, when the map is caps-aware** — any peer in it carries a non-empty `caps` list
  (`04`; `api.Peer.caps`) — iff the peer's `caps` contains `punch2`. A peer without it gets the
  old form even if its `client_version` is a release ≥ v0.5.8.
- **otherwise** (a coordinator before v0.5.11, or a map in which no peer has caps; and every
  client up to v0.5.10) iff the `client_version` the network map gives for it is exactly of the
  form `vX.Y.Z` (decimal numbers, nothing after) and compares ≥ `v0.5.8`. Any other string
  (empty, `dev`, `v0.5.8-3-g…`, a suffix of any kind) counts as older.

Then:

| Peer per the map | Probe sent to it | Its Punch (`0x30`) | Its Punch2 (`0x32`) |
|---|---|---|---|
| known to speak Punch2 | Punch2 | **not answered** | answered |
| anything else | Punch | answered | answered |

A client that reports a `client_version` of the form `vX.Y.Z` ≥ `v0.5.8` in its sync requests
(03), or that a v0.5.12 coordinator gives the `punch2` cap (it does so for a release ≥ v0.5.8
together with a session token, for bare reply-only entries, and for everyone under
`-withhold-from-old-clients`), therefore MUST send Punch2, and MUST answer Punch2, toward peers
known to speak it: they send it nothing else and do not answer its Punch. A client SHOULD apply
the same table to its own peers (a Punch from a peer that sends Punch2 is a copy of an old
probe), and SHOULD read `caps` as v0.5.12 does: with caps, a `dev` or `vX.Y.Z-N-g…` build that
sends a session token is still not given the caps, but a bare peer (no version) is.

**Responder (`client/relaynet/magicsock.go:244-277,356-385`; test `TestPunch2Answered`).** On a well-formed
Punch2 (exactly 52 bytes) a node MUST:

1. find the sender among its **current peers** by the tag: the tag must equal
   `tag(punch_key(own, P), e, P's WireGuard key)` for some current peer P and some epoch
   `e ∈ {E−1, E, E+1}`, E being the epoch of the node's own clock (§3.14). No match → no answer.
   (Upstream keeps a table of all peers' tags for the three epochs, rebuilt when the peer set or
   the epoch changes.)
2. verify the MAC under that pair's punch key; else no answer;
3. require `|time − own clock in Unix ms| ≤ 120 000`; else no answer;
4. pass `time` to a replay window (§3.12, 1024 wide) kept **per peer**; a value already seen, or
   1024 or more below the highest value seen from that peer, gets no answer;
5. answer with `PunchAck(txid, observed = source address)` to the (unmapped) source address,
   subject to pacing.

A prober MUST therefore send strictly increasing `time` values to a given peer, also across the
several candidates of one round, and SHOULD keep them within a second of its clock. Upstream
uses `max(now_ms, last value sent to that peer + 1)` for the first candidate of a round and +1
per further candidate (`client/relaynet/magicsock.go:444-466`). A node whose clock is more than 2 minutes from a
peer's gets no answers from it (the PQ exchange asks the same of clocks, `06` §7.5).

**Pacing of PunchAcks (`client/relaynet/magicsock.go:18-25,309-350`; test `TestPunchAcksPaced`).** Per answering
node: 1/s (burst 16) per peer, and 2/s (burst 16) per source (IPv4 address or IPv6 /64) of the
probe; at most 1024 sources are tracked (buckets that have refilled are dropped when the table is
full; if none has, a probe from a new source is not answered). A probe over either pace is not
answered; for a Punch2 its `time` value has been consumed by step 4. A prober MUST NOT assume
every valid probe is answered.

**Rounds (`client/relaynet/paths.go:69-75,1100-1146`; test `TestProbeRoundsBackOff`).** For a peer in relay mode
with candidates, rounds are 30 s, 1 min, 2 min, then 5 min apart while none is answered. The
backoff starts over (next round at once) when the peer's candidate lists change, when the
network changes or the machine wakes (`Kick`, `client/daemon/netwatch.go:178`), and when the
peer leaves relay mode; a valid probe **from** the peer resets it too, with the next round no
sooner than 30 s after the last. A peer whose WireGuard traffic went through a relay within the
last minute is probed at least once a minute regardless.

---

## 11. Client path selection

### 11.1 Inputs

From each network map (`client/daemon/apply.go:280-446`):

- per peer, **direct candidates**: `peer.endpoints` in map order, with invalid, zoned,
  port-0, unspecified, multicast, loopback and link-local addresses and addresses inside the
  mesh's ranges dropped — from v0.5.11 also addresses in the relay path prefix
  `fd73:7562:7370::/48`, `0.0.0.0/8` and `255.255.255.255` — IPv4-mapped addresses unmapped and
  duplicates removed (`client/daemon/daemon.go:774-806`; the path selector drops relay path
  addresses again, `client/relaynet/paths.go:378-388`). Peers left out because they share a mesh
  address (`05` §5.1) get no candidates and no relay path. **Changed in v0.5.8:** the list is then *arranged* for
  where this node is, before it is cut (§11.7): the first **4** are walked and the first **8**
  are probed (`client/relaynet/paths.go:355-376,412-471`). Up to v0.5.7 the list was `pickEndpoint(...)` followed
  by the map order, cut to 4;
- `NetMap.relays`, `NetMap.tickets` and `NetMap.relay_tickets` (§5.7), given to the relay
  manager only if the map is not quarantined and its lease has not expired; otherwise the manager
  is given no relays (all relay connections close) (`client/daemon/apply.go:247,433-438`);
- per peer, its tranche name (for §5.7) and whether it speaks Punch2 (§10.1: by `caps` when the
  map has them, else by version) (`client/daemon/apply.go:389-392`);
- this node's own public addresses (the coordinator's `self.public_addr` and, on the userspace
  datapath, the mappings relays saw) and interface subnets (`client/daemon/apply.go:291-302`);
- the current peer set (`Paths.Has`), used to filter deliveries and punch probes, and the map's
  `revoked_serials`, used to refuse relay certificates (§5.1).

### 11.2 Relay manager lifecycle

- `UpdateTickets(relays, tickets, relay_tickets)` (`client/relaynet/relaynet.go:234-287`): a relay that
  disappeared, whose **name, identity or endpoints** changed, or for which the map has no bundle
  (§5.7) is stopped (its connection closed). A change of `priority` or `serves` alone only
  updates what steers the choice of relay (v0.5.8; before, any change of the relay's JSON
  description restarted it).
- **New tickets.** Changed in v0.3.x: if only the bundle differs from the previous map's, a
  running relay is **not** restarted; new tickets are registered **over a second connection
  while the first keeps serving** (upstream commit 626eaca; test
  `TestNewTicketsKeepRelayUsable`). **Changed in v0.5.8** (`client/relaynet/relaynet.go:311-368,429-440,704-734`;
  tests `TestRegistrationKeptForSameTickets`, `TestMapsDuringRegistration`): every map carries
  freshly signed tickets (`issued` = map build time), and up to v0.5.7 each one meant a new TLS
  connection and registration with every relay. Now the current registration is **kept** while
  the new bundle *says the same* as the registered one (same `src_node`, `src_key`, `relay` and
  set of 32-byte `dsts`) and less than half of the registered bundle's life
  (`issued + (expires − issued)/2`) has passed. The newest bundle is then registered when that
  half-time comes, or 30 s before `RelayRegistered.expires`, whichever is first. A bundle that
  says something different is registered at once. Relays MUST tolerate re-registration and a
  node briefly holding two connections; the newest-wins rule (§5.5) drops the older one.
- `Reregister()` (**new in v0.4.1**, `client/relaynet/relaynet.go:401-413`): makes every running relay register
  again the same way (second connection first), whatever its tickets. The client calls it after
  every successful node-certificate renewal (03 §7.1; `client/daemon/sync.go:459`), so a
  registration made with a certificate the coordinator just retired (rename, identity change) is
  replaced before the relay drops it, and (v0.5.8) when the network changed or the machine woke
  (`client/daemon/netwatch.go:166`).
- Per relay (`client/relaynet/relaynet.go:443-801`):
  1. Requires a `tls` endpoint (the first one listed); a relay without one is never used.
  2. Resolves the TLS host (IP literal or DNS name; up to 4 addresses tried, §5.1) and, if
     present, the first `udp` endpoint's host; the UDP address is chosen as in §6.2.
  3. TLS-dials with the node certificate, `ServerName = relay.identity`, TLS 1.3, pinned root,
     revocation check (§5.1), TCP keep-alive as in §2.
  4. Registers (§5.2), installs session/key (counter 0, fresh replay window, zero bind nonce,
     capabilities from the reply), sends one beat at once (§6: BindCheck, or Bind + Echo).
  5. Reads stream frames (Deliver, Status) until the connection ends; a writer goroutine sends
     queued stream frames (§11.3). When a registration is due (above), it registers again on a
     **new** connection; on success it installs the new session, closes the old connection and
     sends a beat for the new session; on failure it keeps the current registration and tries
     again after 5 s, doubling to 60 s (v0.5.8; a fixed 5 s before).
  6. When the connection fails or closes: wait the backoff and repeat with the relay object's
     **current** tickets. The backoff is 2 s, doubling to 60 s across consecutive attempts; new
     tickets or `Reregister` cut a wait short. **Changed in v0.5.8** (upstream finding #84; test
     `TestRelayCantForceReregistration`): the backoff returns to 2 s only after a registration
     that **lasted at least 1 minute** (v0.2.1 never reset it; v0.3.x–v0.5.7 reset it after any
     accepted registration, so a relay that accepted and hung up had the node back every 2 s),
     and a registration is not renewed for its expiry sooner than 1 minute after it was made,
     whatever `RelayRegistered.expires` says.
- Every 20 s for every relay: one beat (§6.2, §6.5).

### 11.3 Sending through a relay (`client/relaynet/relaynet.go:1171-1211`)

- UDP is used when `now − udpOK < 60 s` (an EchoReply or BindAck arrived within the last 60 s),
  the UDP address is valid, and the relay is registered: send the UDP-form Data (session, next
  counter, MAC) to the relay's UDP address, from the shared socket (§11.6).
- Otherwise, if the TLS connection is up: the stream-form Data, length-prefixed, is put on that
  connection's send queue (256 frames) and written by its writer goroutine with a 5 s deadline
  per frame. If the queue is full the frame is dropped (`relay send queue full`).
- Otherwise: the send fails (`relay unavailable`) and the datagram is dropped.

**Changed in v0.5.7** (upstream findings #34, #35; `client/relaynet/relaynet.go:636-702`; test
`TestStalledRelayNeverBlocksSend`): sending never blocks the datapath. Up to v0.5.6 the stream
write happened on the caller's goroutine under a lock, so a relay that stopped reading its
stream stalled all of a node's traffic. Now a write that fails or times out drops the
registration at once (the relay is not `Usable` until it has registered again); after a
**timeout** the relay is also ranked after all others for 1 min, doubling up to 15 min with each
further timeout (an hour without one starts over).

### 11.4 Relay choice (`client/relaynet/relaynet.go:1215-1271`, `client/relaynet/paths.go:231-240,911-975`)

`Usable(dst)` lists relays that are registered, not exhausted (`now > exhaustedUntil`), not
marked unreachable for `dst` (`now > unreachable[dst]`), and that serve `dst` and were given it
in their tickets (§5.7); sorted by: not stalled (§11.3) before stalled, then `priority`
ascending, then measured RTT ascending (no RTT yet = 1 h), then name. A UDP path is not required
for a relay to be usable.

The relay for a packet is evaluated **per packet** (WireGuard datagrams and PQ messages alike):
the first of `Usable(dst)` that is not *passed over* for that peer, or `Usable(dst)[0]` when all
are.

**Passing a relay over (v0.5.7; rule changed in v0.5.8;** `client/relaynet/paths.go:28-33,581-644`; test
`TestRelayPassedOverAfterSilentRounds`**).** While a peer is relayed, the client watches what it
sends to the peer through the relay it uses and what comes back *through that relay* (a Deliver
from the peer, or a believed NotRegistered/Denied about it, remembered for 2 min). A *round* is
15 s that begin when frames go out with nothing heard since; it counts as silent if frames went
out through at least half of it and nothing was heard. After **3** silent rounds in a row the
relay is passed over for that peer for 10 min, doubling with each repetition up to 1 h, and the
next usable relay carries the peer. Rounds in a row start over when the relay delivers or
answers, when sending pauses for more than 30 s, or when another relay is chosen; once every
usable relay is passed over the marks are cleared. (v0.5.7 passed a relay over after a single
15 s without a handshake.) An offline peer does not trigger this: the relay answers
NotRegistered, which is an answer.

### 11.5 Per-peer state machine without traffic counters (`client/relaynet/paths.go:491-579`)

Modes: `direct`, `punched`, `relay` (and `none` for display). `Evaluate` reads each peer's
current WireGuard endpoint, last-handshake time and byte counters from the datapath.

**Changed in v0.5.8:** once the datapath has reported a non-zero byte counter (or last-receive /
last-send time) for any peer, paths are judged by traffic (§11.7) for the rest of the session.
The v0.5.12 daemon always passes the counters (`client/daemon/paths.go:188-190`), so the rules of
this section apply only until the first byte has moved, and to a caller that passes none. They
are the rules of v0.5.7 and earlier:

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
| 5 | mode = relay ∧ not live | if `now − since < 15 s`: wait. Else, if the peer has candidates, go back to candidate 0 (mode `direct`); otherwise just reset `since` |

Endpoint changes are pushed to the datapath (`SetEndpoint`) only when the endpoint actually
changes. Initial endpoint when a peer is first configured: the last endpoint set, else candidate
0, else the relay endpoint (`client/relaynet/paths.go:473-489`).

**When `Evaluate` runs (v0.5.8, informative;** `client/daemon/paths.go:16-56,193-269`**).** Up to
v0.5.7 every 1 s. Now: every 1 s while data passes and for 15 s after; 3.05 s after a handshake
was begun on the userspace datapath; every 1 s for 3 s after a round of punch probes and while a
peer rests on a direct address on trial (§11.8); at once when a map was applied, the network
changed or the machine woke; otherwise every 30 s (userspace) or 5 s (kernel datapath), and not
at all while there are no peers.

**Keeping a punched endpoint (new in v0.3.x, upstream commit f52905a;** `client/relaynet/paths.go:1000-1023`): for
**15 s** after a peer was switched to `punched`, WireGuard datagrams that still arrive from that
peer through a relay are injected into the userspace datapath as coming from the punched direct
address instead of the peer's virtual address. Otherwise WireGuard, which roams to the source of
every authenticated packet, would roam back to the relay before the peer had seen our direct
packets, and the switch would never stick. After 15 s relayed packets again appear from the
virtual address, so a broken direct path heals by roaming back to the relay. This is local
behaviour; it needs nothing from the peer or the relay.

**A relabelled address belongs to one peer (v0.5.8, upstream finding #57;**
`client/relaynet/paths.go:1025-1089`, `client/daemon/wiring.go:55-78`; test `TestPunchHeld`**).** While relayed
datagrams of peer P are given a direct address A as their source (above, and for 15 s after the
last such datagram), the userspace WireGuard device treats A like a virtual address: a datagram
with source A is accepted for P only. A client that relabels relayed datagrams this way MUST
apply the same rule, and MUST accept a datagram from a virtual address only for the peer that
address stands for; otherwise a relay could move one peer's endpoint to another peer's address
by delivering under a chosen `src`. (The device side is in `05-datapath.md`.)

Note: docs/relay.md describes "re-check the lowest-priority relay every 60 s"; v0.5.12 has no such
timer — relay choice is re-evaluated per packet (§11.4) and status-driven exclusions last 5 s or
until `resume_at` (at most 25 h).

### 11.6 Datapath integration

**Userspace datapath** (`client/relaynet/magicsock.go`): one UDP socket (the WireGuard port) carries WireGuard,
relayproto frames and punch probes. Inbound datagrams starting with the magic are handled as
control (Punch/Punch2 → PunchAck; PunchAck → confirmation; everything else → relay manager);
others go to WireGuard (`client/relaynet/magicsock.go:200-304`). A relayed peer's WireGuard endpoint is a
**virtual address** in `fd73:7562:7370::/48` (ULA, never routed): bytes 12..15 hold a per-peer
counter (from 1, stable for the daemon session), port `1` for WireGuard and `2` for PQ
(`client/relaynet/paths.go:77-86,249-278`). WireGuard writes to a virtual address become `Data(channel 1)` via
the relay of §11.4 (`client/relaynet/magicsock.go:480-510`); Deliver(channel 1) from a current peer is injected
into WireGuard as if received from the source peer's virtual address (or its punched address,
§11.5), so WireGuard roaming moves peers between paths without new handshakes. From v0.5.8 a
read of the socket that fails is retried with a pause doubling from 10 ms to 1 s, and after 8
failures in a row the session is rebuilt (`client/relaynet/magicsock.go:129-198`); informative.

**Kernel datapath** (`client/relaynet/forwarder.go`): the kernel owns the WireGuard socket, so:
- the relay manager uses its **own** ephemeral UDP socket (all addresses, OS-chosen port) for
  Echo, Bind/BindCheck, UDP Data and receiving Deliver/Status/BindAck (`client/relaynet/relaynet.go:187-212`);
- for each relayed peer the forwarder opens a UDP socket on `127.0.0.1:<ephemeral>` and that
  becomes the peer's kernel WireGuard endpoint. Datagrams arriving there **from
  `127.0.0.1:<wg port>` only** are sent as `Data(channel 1)` to the peer via the relay of §11.4;
  other sources are ignored. Deliver(channel 1) from the peer is written from that same socket to
  `127.0.0.1:<wg port>`, so the kernel sees a consistent endpoint and roams to a direct address by
  itself when the peer appears there. Sockets are opened only for current peers and
  closed for peers no longer in the map (`client/relaynet/forwarder.go:151-235`).
  **From v0.5.11** a Deliver is written to the kernel only if it is the named peer's: an
  initiation must decrypt to that peer's static key (at most 10, then 5 a second, per peer), and
  a response, cookie reply or transport message must carry a receiver index the kernel sent to
  that peer through the forwarder (`05` §4.2; `client/relaynet/forwarder.go:84-148,190-201`). A
  session made directly that moves to a relay passes again after the next handshake through the
  relay.
- No punching and no Mapped/NAT reporting on this datapath.

**PQ messages** (both datapaths, `client/daemon/apply.go:134-153,399-400`,
`client/daemon/wiring.go:320-341`): each peer's PQ endpoint list holds its virtual PQ address
(`…:2`) — **last** from v0.5.8, after the peer's direct candidates at its PQ port (first, up to
v0.5.7; see `06-pq-psk.md` for how the exchange uses relay paths); PQ frames addressed there are
sent as `Data(channel 2)` via the relay of §11.4, and Deliver(channel 2) is injected into the PQ
exchange as coming from the source's virtual PQ address. PQ framing is in `06-pq-psk.md`.

**Deliveries from non-peers** (both datapaths): the relay manager drops every Deliver whose `src`
is not a current peer before handing it to the datapath (`client/relaynet/relaynet.go:1006`, `IsPeer` =
`client/daemon/wiring.go:273`), so a misbehaving relay cannot make a node allocate virtual
addresses, sockets or goroutines for arbitrary keys.

### 11.7 Path selection by traffic (v0.5.8)

Upstream findings P3, W6. Local behaviour: nothing here is visible on the wire except which
address handshakes and data go to, and when. It is specified because it decides how soon a
client leaves a broken path, and so how a relay or peer experiences it. Source:
`client/relaynet/paths.go:35-60,98-120,646-883`; tests in `client/relaynet/paths_traffic_test.go`.

Inputs per peer: the datapath's endpoint, last handshake and byte counters; what the userspace
socket saw go to the endpoint (handshake messages included); WireGuard datagrams handed to a
relay. A *send* is any of these growing; an *answer* is a completed handshake or received bytes.

- **Idle is not broken.** A peer nothing was sent to for 12 s is idle. Its endpoint is put to
  rest where the next attempt should start: the endpoint that last answered, else the best
  candidate, else the relay endpoint. (Up to v0.5.7 an idle peer was walked through its
  candidates and the relay around the clock.)
- **Answered sends:** the path works; the datapath's current endpoint is remembered as *good*.
- **Unanswered sends** form a streak (a send more than 8 s after the previous one starts a new
  streak; a 25 s persistent keepalive is therefore never an attempt). The current endpoint is
  given up, and the next of the plan set, when:
  - *no session* (no handshake within 180 s): after `n` handshake messages went unanswered and
    `3 s + (n−1)·5 s` passed since the first, with `n` = 2 for the good endpoint, 1 for any
    other direct candidate, 3 for the relay endpoint;
  - *with a session*: 20 s of unanswered sends on the good endpoint, 13 s on any other.
- **Plan** for an attempt, in order, without repeats: the current endpoint; the good endpoint;
  the relay endpoint at once if a session was running; the walked candidates; the relay endpoint.
  It goes round until something answers or sending stops. The relay endpoint is skipped while no
  relay is usable for the peer.
- **Candidate order** (`client/relaynet/paths.go:390-471`; test `TestCandidateOrder`), applied when the node
  knows its own place (§11.1): loopback, link-local, unspecified and multicast addresses are
  dropped; private addresses (RFC 1918, ULA, 100.64.0.0/10) are kept only if on a subnet of this
  node or if the peer is behind the same NAT (one of its candidates is an address others see
  this node at), and then go **first** (those on this node's subnets before others) — except a
  private address on this node's subnet when the node knows its public address and the peer does
  not share it, which goes **last**; public addresses stay in map order, IPv6 ones only if this
  node has a global IPv6 address or is on that subnet. The walk takes the first 4, but if that
  leaves an address family out entirely, the fourth place goes to the best address of that
  family. Probes go to the first 8.
- A confirmed punch (§10) moves a relayed peer to the confirmed address at the next evaluation,
  as in §11.5 rule 1.

### 11.8 Leaving a relay without a punch (v0.5.8)

A peer on the kernel datapath cannot answer probes, and before v0.5.8 a pair with such a node
stayed on a relay for good once it was there. Source: `client/relaynet/paths.go:813-860,918-975`,
`client/relaynet/magicsock.go:480-510`; tests `TestRelayedDatagramsAlsoGoDirect`,
`TestRelayedPeerTriesDirectWhenIdle`.

- **Node with the userspace socket:** while a relayed peer's WireGuard datagrams flow, and UDP
  works toward at least one relay, every such datagram is **also** sent to one direct candidate
  for 1 s, then not again for 30 s, 1 min, 2 min, 5 min (5 min from then on); each try takes the
  next walked candidate in turn. The copy is the same WireGuard datagram, byte for byte. If the
  direct copy arrives first, the peer's WireGuard accepts it, roams to its source and answers
  there (the relayed copy is then rejected by WireGuard's replay window); this node roams when
  that answer arrives. If no copy arrives, nothing changes. A receiver needs nothing beyond
  standard WireGuard roaming and replay protection. PQ messages are never copied this way.
- **Node on the kernel datapath:** when a peer whose good endpoint is the relay is idle, its
  endpoint is parked on its best direct candidate (a *trial*) on the same schedule of waits, if
  UDP works toward a relay; the next packets try the direct path and go back to the relay if
  nothing answers within one handshake message's 3 s.

---

## 12. Normative requirements summary

### 12.1 Relay MUST

1. Listen on UDP and TCP; require TLS 1.3 with a verified client certificate chaining to the
   pinned mesh root, present its relay identity chain, and extract the node identity with the
   `ParseIdentity` rules (§5.1).
2. Read exactly one registration (≤ 65535 bytes, stream-framed JSON) after the handshake, validate
   it in the order of §5.3 (including the revoked-serial check and, from v0.5.8, the `relay` and
   `serves` checks; from v0.5.11 the previous ticket keys and the newest-bundle check), and answer
   with `RelayRegistered` (§5.4); close the connection after a refusal.
3. Generate a fresh random 16-byte session id and 32-byte MAC key per registration; let the newest
   registration per WireGuard key win and close the superseded connection; allow a node at least
   two concurrent connections so it can re-register before dropping the old one.
4. Verify the length, session, expiry, truncated HMAC-SHA-256 MAC (constant time) and counter
   (1024-frame replay window, after the MAC) of every UDP Bind, Keepalive, BindCheck and Data
   frame, and drop failures **silently** (§3.12, §6.1, §6.5, §7).
5. In a session without `bind-check`: treat Bind and Keepalive identically, setting the binding to
   the source address and refreshing `lastSeen`, but only for a counter above the one that last
   set the binding. In a session with `bind-check`: let only a BindCheck that echoes, from the
   same address, the nonce last sent there set or refresh the binding, and answer each accepted
   BindCheck with a BindAck carrying a fresh random nonce (§6.5).
6. Answer well-formed (35-byte) Echo with EchoReply to its source, regardless of registration,
   enablement or cap, rate limited, and not count it as egress.
7. Apply the forwarding decision order of §8.2 exactly, including Status codes and `resume_at`;
   send Status only for authenticated Data.
8. Deliver over UDP only to a binding set (or, with `bind-check`, confirmed) within the last 60 s,
   with the destination's session MAC and the next relay→node counter, else over the
   destination's TLS stream; never block forwarding on a slow stream (bounded queue, drop +
   refund).
9. Enforce the daily egress cap and per-owner share as specified in §9 (bytes counted, never
   exceed, fixed-offset day that only moves forward unless it is more than a day ahead of the
   clock, persisted counter), and send LimitReached with the time the counter resets.
10. Drop registrations whose tickets expired (at least every 5 s and on every use) and, at once,
    registrations whose key becomes denylisted, whose certificate serial becomes revoked, whose
    tranche it no longer serves, or (v0.5.11) whose bundle's ticket key is no longer accepted.
11. Forward payload and channel unmodified; accept only channels 1 and 2 and payloads ≤ 1500 bytes;
    reject stream frames of length 0 or > 4096 after registration by closing the connection.
12. Ignore non-Data frames on the stream and unknown/malformed/unauthenticated UDP frames without
    replying.
13. Write the registration reply before any other frame on the stream (§5.4), and send every UDP
    EchoReply, Deliver, Status and BindAck from the address and port of its advertised `udp`
    endpoint (§7).
14. List in `RelayRegistered.caps` only capabilities the request listed and that it applies to
    the session; serve a session that lists none as in v0.5.7 (§5.6), unless configured to
    require `bind-check` (§6.5).
15. (v0.5.11 and later relays; SHOULD for others) Refuse a bundle older than the newest one registered for
    the same key (§5.3 check 9) and answer Denied when the destination's newer bundle omits the
    sender (§8.2); charge UDP frames that name a live session to that session before the source
    address, so frames forged from a node's address can't starve it (§8.4).

### 12.2 Client MUST

1. Connect to every relay in a non-quarantined, unexpired map that has a `tls` endpoint and a
   ticket bundle, send the relay's identity as SNI, verify the relay certificate against the
   pinned root and `relay.identity`, refuse it if its serial is in the map's `revoked_serials`,
   and present its node certificate chain (TLS 1.3).
2. Send, verbatim, the relay's own bundle from `relay_tickets` when the map has one, else the
   map's `tickets`, as `RelayRegister` in the first stream frame (never more than 65535 bytes),
   and refuse to use a reply with an `error` or wrong-length `session`/`key`.
3. Re-register before `expires` (v0.5.11: 30 s before) and when the map's tickets for that relay
   allow something else than the registered ones; it SHOULD do so on a new connection before
   closing the old one, and SHOULD NOT re-register for every new map whose tickets differ only
   in their times (v0.5.12 does both, §11.2). It MUST NOT register a bundle issued before one it
   has already registered at that relay: a v0.5.12 relay refuses it (§5.3 check 9), and the
   relay's `Status(Denied)` for a pair whose newer bundle dropped the other is final for that
   bundle (§8.2). It MUST register with the per-relay bundle where the map has one: a relay with
   `RELAY_REFUSE_ANY_RELAY_TICKETS=true` refuses the legacy one.
4. Keep its UDP binding alive at least every 60 s (v0.5.11: 20 s) from the socket on which it
   wants deliveries: with BindCheck (§6.5) in a session whose reply listed `bind-check`, with
   Bind otherwise; with a counter that starts at 1 for each registration and grows by one per
   UDP frame of any type.
5. Use UDP Data only while the UDP path is confirmed (an EchoReply from the relay's address, or
   an authenticated BindAck, within 60 s), otherwise use the TLS stream; accept Deliver on both.
6. Accept a UDP Deliver, Status or BindAck only from a relay's UDP address, with a valid MAC
   under that relay's current session key and a counter its replay window accepts; accept an
   EchoReply only from the address the Echo went to; drop deliveries from keys that are not
   current peers.
7. Honour Status: LimitReached → stop using that relay until `resume_at` (v0.5.11: at most 25 h);
   NotRegistered/Denied → avoid that relay for that destination for a while (v0.5.11: 5 s), but
   only for a current peer it just sent to through that relay (§7); BadSession → re-register.
8. Choose relays by `priority` ascending first (v0.5.12 tie-breaks: RTT, then name), among those
   that serve the peer's tranche and whose registered tickets name the peer (§5.7).
9. Treat relayed WireGuard and PQ payloads exactly as if received directly from the peer (they are
   authenticated end to end; the Deliver `src` key only selects the peer), and accept a datagram
   from a peer's relay address (virtual, or relabelled §11.5) for that peer only.
10. On the userspace datapath, answer only authenticated probes from current peers with an
    authenticated PunchAck, following the form table and the Punch2 checks of §10.1, and confirm
    a punch only from an authenticated PunchAck from the probed address (compared unmapped).
11. Report `mapped`/`nat` only when the echoes or BindChecks were sent from the WireGuard socket.
12. Never let a relay block its datapath or drive its reconnect rate: bound and never block
    stream sends (§11.3), and back off reconnects however early a relay ends a registration
    (§11.2).

---

## 13. Compatibility (informative but relevant to interop)

- **relayproto version 2 is not compatible with version 1, and there is no negotiation.** The
  version is the third magic byte; v0.3.x and later nodes and relays send `"SR" 0x02` and treat
  anything else as "not a relay frame", and v0.2.x ones do the reverse (`core/relayproto/relayproto.go:41-45`;
  v0.2.1 contract, `07` §3). The registration (JSON over TLS, §5.2–5.4) is compatible, so across
  those versions **registration succeeds but nothing else works**:
  - a **v0.3.x+ client with a v0.2.x relay** registers, but its Bind and Echo (UDP) and its stream
    Data are ignored by the relay, and the relay's stream Deliver/Status (version 1) are ignored by
    the client. The client never gets an EchoReply, so it sends over the stream; the relay counts
    as **registered and usable** (`Usable` does not require UDP), so peers whose direct paths fail
    are moved onto it and their traffic is silently lost. From v0.5.7 the client passes such a
    relay over for a peer after three silent rounds (§11.4) if another relay is usable. The same
    holds for a **v0.2.x client with a v0.3.x+ relay**.
  - relayed traffic between a v0.2.x node and a v0.3.x+ node is impossible through either kind of
    relay (each relay speaks only one version, and each node only one).
  - punch probes are ignored across versions (a v0.3.x+ node never answers an SR1 Punch; a v0.2.x
    node passes an SR2 Punch to WireGuard, which drops it).

  The coordinator does not filter relays by protocol version
  (`server/coord/netmap.go:240-283`); `serves` (`08` §3) is the only lever (e.g. serve upgraded
  tranches only from upgraded relays).
- Clients older than v0.2.0 do not register with relays and do not answer Punch. A v0.5.12 node
  relaying to such a peer gets `NotRegistered` and keeps looking for a direct path.
- A v0.1.x coordinator sends maps without `relays`/`tickets`; a v0.5.12 client then runs no relay
  connections, and path selection keeps retrying direct candidates.
- The PQ exchange over a direct path is unaffected by the relayproto change (`06` §10).

### 13.1 The v0.5.8 additions across versions

"Old" = v0.3.x–v0.5.7 (relayproto 2 without the additions); "new" = v0.5.8–v0.5.12. Everything
below follows from §5.6, §5.7, §6 and §10.1.

| Combination | What happens |
|---|---|
| new node ↔ new relay | `caps:["bind-check"]` both ways; BindCheck/BindAck; no Echo while registered; per-relay tickets if the coordinator is new |
| new node ↔ old relay | the relay ignores `caps` and answers without it; the node sends Bind + Echo as before, and accepts the EchoReply only from the relay's address. The relay ignores a `relay` field in the bundle, so a per-relay bundle registers. An old relay does not learn `serves` and does not enforce it; the node still does (§5.7) |
| old node ↔ new relay | no `caps` in the request → none in the reply; Bind sets the binding unchecked (§6.1) unless `RELAY_REQUIRE_BIND_CHECK=true`, in which case the node is served on its stream only (its UDP Data is still accepted; it gets EchoReplies, so it keeps sending Data over UDP). The node registers with `NetMap.tickets` (no `relay` field), which a new relay accepts. If the relay has a `serves` list, a node of another tranche is refused at registration; the old node retries with its backoff |
| old node, new relay, stream Status | paced at 20/s per node (§7); an old node sees fewer Status frames, with no other effect |
| new node probing old node | Punch (old form), since the map gives the peer no `punch2` cap (v0.5.11 maps) or shows no `vX.Y.Z` ≥ v0.5.8; the old node answers it |
| old node probing new node | Punch; answered, since the new node does not know the peer to speak Punch2 |
| new node probing new node | Punch2 only; each ignores the other's Punch. Needs clocks within 2 minutes |
| third-party client reporting `vX.Y.Z` ≥ v0.5.8 | MUST implement Punch2 both ways (§10.1) or it is never punched to nor answered; SHOULD list `bind-check` (else it is an "old node" to relays and loses UDP deliveries where `RELAY_REQUIRE_BIND_CHECK` is set) |
| new coordinator, old node | the map still carries `tickets` (every peer) next to `relay_tickets`; the old node ignores the latter |
| old coordinator, new node | no `relay_tickets`, no `serves`: the node registers `tickets` everywhere and uses any relay for any peer |

A relay never learns a node's client version; "old" and "new" are, to a relay, only "listed
`bind-check`" or not. Two nodes never negotiate directly; the map decides. Up to v0.5.10 that is
the peer's `client_version` (reply-only peers come without it from v0.5.8 and are treated as
old, but they also come without candidates, so they are not probed). From v0.5.11 a client uses
the peer's `caps` instead when any peer in the map carries caps: `punch2` (§10.1) and
`pq-large-fragments` (`06` §6.1). A v0.5.12 coordinator gives both to a peer that reports a
session token and a release version ≥ v0.5.8, to every bare reply-only entry, and to every peer
when `-withhold-from-old-clients` is set; to no other (`04`).

### 13.2 The v0.5.11 additions across versions

| Combination | What happens |
|---|---|
| v0.5.11 relay, coordinator before v0.5.11 | no `previous_ticket_keys`: one key, as before; the newest-bundle check, the Denied of §8.2 step 3a, per-owner shares and session-first charging apply regardless |
| relay before v0.5.11, v0.5.11 coordinator | the relay ignores `previous_ticket_keys`: during a ticket-key rotation it refuses bundles under the previous key (`bad ticket signature`) and keeps registrations made under it until they expire; its denylist and revoked serials now cover only its served tranches (`08`), which is all it enforces anyway |
| client before v0.5.8 at a relay with `RELAY_REFUSE_ANY_RELAY_TICKETS=true` | refused with `tickets name no relay; update the client`; it retries with its backoff and never registers there |
| client that registers an older bundle (a third-party client that keeps the first bundle it saw, or one switching between maps) | refused with `tickets are older than ones already registered; use the newest` while the newer bundle is unexpired |
| v0.5.11 client, coordinator before v0.5.11 | maps carry no `caps`: forms are chosen by `client_version` as in v0.5.8 |
| client before v0.5.11, v0.5.11 coordinator | ignores `caps`; chooses by `client_version`. With `-withhold-from-old-clients` a bare peer gets both caps, so a v0.5.11 node speaks Punch2 and two-fragment PQ to it while a v0.5.8–v0.5.10 node, which sees no version, uses the old forms; both directions still work, since every v0.5.8+ node accepts both PQ sizes and Punch2 is only sent to peers with candidates |

---

## 14. Interop notes and docs/code differences (summary)

- **Interop note:** relayproto v2 (v0.3.x and later) and v1 (v0.2.x) do not interoperate;
  cross-version registrations succeed and then black-hole relayed traffic (§13).
- **Interop note (security):** without `bind-check` a relay delivers to any address an
  authenticated Bind came from (§6.1); `RELAY_REQUIRE_BIND_CHECK` closes that for a deployment
  with no client older than v0.5.8 (§6.5).
- **Interop note (security):** an old-form Punch names the sender's WireGuard key and is
  replayable; v0.5.8+ nodes use it only with peers the map does not show to be on v0.5.8+ (§10.1).
- **Interop note:** a v0.5.8+ relay completes TLS only for a ClientHello naming it (§5.1).
- **Interop note:** registrations > 65535 bytes fail locally from v0.5.8; clients up to v0.5.7
  sent a corrupt frame (§3.11).
- **Interop note:** the client reads the registration *reply* with a 4096-byte limit; a relay
  must keep the reply small (it is under 200 bytes).
- **Interop note:** v0.5.12 clients send Bind every 20 s and never Keepalive in sessions without
  `bind-check`; with it, BindCheck every 20 s and no Echo (§6.2, §6.5).
- **Interop note:** up to v0.5.7 every new map re-registered with every relay over a second
  connection; from v0.5.8 only when the tickets allow something else or are half spent (§11.2).
  A relay must allow a node more than one connection (v0.5.12 relays allow 4).
- **Interop note:** a LimitReached with `resume_at = 0` excludes the relay for no time (§7).
- **Interop note:** Echo is the only unauthenticated relay answer; it is padded (35 → ≤ 35 bytes)
  and rate limited, so it does not amplify. EchoReply is unauthenticated: from v0.5.8 a client
  takes it only from the relay's own address, and in a `bind-check` session not at all, but
  toward an old relay an on-path attacker who can spoof the relay's address can still forge the
  mapping a client learns (and reports to the coordinator; see `04` for what the coordinator
  does with reported mappings).
- **Interop note:** a counter of 2⁶⁴−1 hangs a receiver from before the v0.5.2–v0.5.5 fix (§3.12).
- Fixed since v0.2.1: IPv4 hole punching on the userspace datapath (§10); BadSession reflection to
  unauthenticated sources (§7); the never-reset reconnect backoff (§11.2); every new map closing
  all relay connections before re-registering (§11.2).
- Fixed since v0.5.0: the replay window at 2⁶⁴−1 (§3.12); a full pre-handshake budget locking
  nodes out (§5.1, v0.5.6); a relay stalling or flooding the nodes it serves (§7, §11.3, v0.5.7);
  silently truncated registrations, unchecked bindings for nodes that ask, unpaced stream
  Status, a cap day that could restart, per-source tables that could fill (v0.5.8).
- docs/relay.md vs v0.5.12 (its "v0.5.8 additions" and "v0.5.11 additions" sections agree with
  the code where this document cites them; the differences below are in its older sections):
  - usage flush every 5 s (doc: "fsynced at least every 10 s");
  - kernel-datapath echoes go from a separate ephemeral socket and no Mapped/NAT is reported (doc:
    "from the PQ socket (kernel datapath)");
  - no 60 s relay re-check timer;
  - userspace socket code is `client/relaynet/magicsock.go` (doc: `client/magicsock`);
  - per-node rate burst: the doc says "100 Mbit/s, 2 MB burst"; the code's bucket is
    `max(2 MB, rate/4)` = 3.125 MB at the default rate (`relay/engine/engine.go:295`);
  - "`Status(BadSession)` on the TLS stream only": v0.5.12 can also send it over UDP in the race
    of §7 (MAC'd, to an authenticated sender);
  - "keeps UDP Bind + Keepalive every 20 s per relay": v0.5.12 sends Bind (or BindCheck) only;
  - "v0.2.1 nodes' unauthenticated probes (wire version SR1) are ignored; punching is an
    optimisation, relays still work": relays do **not** work between v0.2.x and v0.3.x+ either
    (§13).

## 15. Open questions

- Ticket key rotation (v0.5.11, `08`): a v0.5.12 relay accepts bundles under the current key
  and the listed previous keys, and drops registrations under a key that leaves the list
  (§5.3). The client has nothing to do but register the bundles of its new map; a client whose
  registration was dropped reconnects with its backoff (§11.2), so a rotation with
  `--overlap 0` costs every node a relay reconnection. Relays before v0.5.11 behave as before
  (one key; old registrations survive until expiry).
- `RelayRegistered.expires` equals the ticket expiry; the client does not check it against its own
  clock beyond scheduling re-registration (a timer of at least 1 s, and from v0.5.8 no sooner
  than 1 min after registering).
- The relay→node counter is shared by Deliver, Status and BindAck; it is taken under the relay's
  lock but the datagram is written after the lock is released (`relay/engine/engine.go:1186-1197,1255-1258,
  1273-1279`), so concurrent UDP frames can leave slightly out of counter order; the 1024-frame
  window absorbs this. A from-scratch relay should keep counters strictly increasing per session.
- `PeerInfo.NoPunch` ("the peer cannot answer probes") exists in `client/relaynet/paths.go:134-143`
  but the v0.5.12 daemon never sets it (`client/daemon/apply.go:389`), so kernel-datapath peers
  are still sent probes they cannot answer.
- A relay grants `bind-check` and then keeps one pending `(address, nonce)` per session: two
  sockets of one node alternating BindChecks for the same session would never confirm. v0.5.12
  clients use one socket per session.

---

## 16. Test vectors

[`vectors/relayproto/`](vectors/relayproto/) builds every frame type independently and checks it
byte for byte against the snapshot's `core/relayproto` (builders, `CheckMAC`, `SessionOf`,
`ParseDeliver`, `ParseStatus`, `ParseBindCheck`, `ParseBindAck`, `ParsePunch2`, `PunchTag`,
`PunchKey` from both sides); `go run .` with the `replace` in its `go.mod` pointing at upstream
`133602a`; full output in [`expected-output.txt`](vectors/relayproto/expected-output.txt). Every
vector of the v0.5.0 contract is unchanged at v0.5.11 (the v0.5.0 generator, run against
`c1d59c4`, printed the v0.5.0 expected output byte for byte); the BindCheck, BindAck, Punch2,
punch-tag and second replay vectors were added in v0.5.10's contract. v0.5.11 changed no frame:
the generator, run against `133602a`, prints the v0.5.10 output byte for byte.

Inputs: session id `000102…0f`; session MAC key `seq(0x20, 32)` = `2021…3f`; txid `a0a1…ab`;
WireGuard private keys `seq(0x10, 32)` (node I) and `seq(0x30, 32)` (node R), giving
`WG_I = d89e3bad…67ff66` and `WG_R = 34e42d4a…8e5847` (the same keys as `06` §9); payload
`040000 00dead`; observed address `198.51.100.7:41641` (IPv6 vectors: `[2001:db8::7]:41641`);
`resume_at` 2026-11-21T15:00:00Z; bind nonces `b0b1…b7` and `c0c1…c7`; Punch2 epoch 498687
(= 1795273200 / 3600) and time 1795273200123 ms.

| Frame | Bytes (hex) |
|---|---|
| Echo (35) | `53520201` `a0a1a2a3a4a5a6a7a8a9aaab` `00`×19 |
| EchoReply, IPv4 (23) | `53520202a0a1a2a3a4a5a6a7a8a9aaab04c6336407a2a9` |
| Bind, counter 1 (44) | `53520210000102030405060708090a0b0c0d0e0f0000000000000001ae834f36d20864110a2f7c6136fa30bf` |
| BindCheck, counter 4, first (nonce 0) (56) | `53520212000102030405060708090a0b0c0d0e0f0000000000000004` `0000000000000000` `00000000` `9d31e2b3bb66a2478ac4b848fc2e87ee` |
| BindCheck, counter 5, nonce `b0…b7` (56) | `53520212000102030405060708090a0b0c0d0e0f0000000000000005` `b0b1b2b3b4b5b6b7` `00000000` `970052b640b2cc684c5883e92aba13d7` |
| Data UDP, counter 3, dst `WG_R`, channel 1 (83) | `53520220000102030405060708090a0b0c0d0e0f0000000000000003` `34e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e5847` `01` `04000000dead` `7ceb7f710cf4fb67a0e1c59dddb17da8` |
| Deliver UDP, counter 1, src `WG_I` (67) | `535202210000000000000001` `d89e3bad79437dbed9f843418304f460ff05c7fe81fe4a9577a804cb9367ff66` `01` `04000000dead` `3668e8e654ad192d37be3e55c6eeab33` |
| Status UDP, counter 2, LimitReached, dst `WG_R` (69) | `535202220000000000000002` `01` `34e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e5847` `000000006b01b1f0` `34be25665a7da8a52ee0a8807a713381` |
| Status stream, NotRegistered (45) | `5352022202` `34e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e5847` `0000000000000000` |
| BindAck, counter 3, not confirmed, nonce `b0…b7`, IPv4 (44) | `535202130000000000000003` `00` `b0b1b2b3b4b5b6b7` `04c6336407a2a9` `4d0d0479039f18abb876046b13bbdb14` |
| BindAck, counter 4, confirmed, nonce `c0…c7`, IPv6 (56) | `535202130000000000000004` `01` `c0c1c2c3c4c5c6c7` `0620010db8000000000000000000000007a2a9` `f17e44da9c3fc2ce54e3f00aa0cfc562` |
| `punch_key(I, R)` | `9592c34da9d08ea54c8bb72edfa27192790b43ad011c0057b26f260816f3c878` |
| Punch from I (64) | `53520230` `d89e3bad79437dbed9f843418304f460ff05c7fe81fe4a9577a804cb9367ff66` `a0a1a2a3a4a5a6a7a8a9aaab` `b7e2882f748e62bb90bee4f2ea59ed19` |
| PunchAck, IPv4 (39) | `53520231a0a1a2a3a4a5a6a7a8a9aaab04c6336407a2a9` `4524efe163e04100331177e317a1338b` |
| punch tag of I, epoch 498687 | `395ed8b896af338c` |
| punch tag of R, epoch 498687 | `c5f31807cacfc4f8` |
| Punch2 from I, time 1795273200123 (52) | `53520232` `395ed8b896af338c` `000001a1fe9f11fb` `a0a1a2a3a4a5a6a7a8a9aaab` `00000000` `7d117c4b1ebe018689cf135c601a4e03` |

Replay window: after accepting 1, 5, 3, 2000 it accepts 977 and rejects 0, a second 1, and 976.
A fresh window accepts 2⁶⁴−2, then 2⁶⁴−1 (once), then 2⁶⁴−1024, and rejects 2⁶⁴−1025.
