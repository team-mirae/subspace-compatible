<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 07 — Relay protocol (relayproto, node ↔ relay, node ↔ node punching, path selection)

Release: subspace **v0.5.18** (commit `531a0a2`, tag `v0.5.18`, branch `main`). Copyright (c) 2026, Mirae Research.

Citations are `path:LINE` relative to commit `531a0a2` (tag `v0.5.18`, branch `main`).

**Changes in v0.5.18 in this chapter** (upstream `v0.5.17..v0.5.18`, 65 commits; README §4). No frame changed. §8.4: the relay checks frames that come from the address a session is bound to at a pace of their own while that session's MAC failures are over their pace. §10.2: a punch call to a peer the map marks `call_mapped_only`, and the answer to such a peer's call, lists the relay-observed mappings only. §3.11: both ends write the stream frames already queued in one write (informative). The relay's renewal and sync timing changes are in 08 §4.6.

**Changes in v0.5.17 in this chapter** (upstream `v0.5.16..v0.5.17`, six commits; README §4). No frame changed. §10.1: the version rule counts build versions; the rounds start over on a punch call after more than 6 min of silence and on a move to another relay, and a round that sent nothing no longer lengthens the next wait. §10.2: calls also go to a peer on a build after v0.5.16. §11.4: only what the datapath authenticated, or the relay's own answer, keeps a relay chosen. §11.7: sends to an address several peers share count per peer, by the `mac1` of handshake initiations. §11.8: the copy schedule starts over when a peer leaves relay mode.

**Changes since v0.6.0-next in this chapter.** No existing frame, byte layout, status code or
registration field changed: `relay/engine` is byte-for-byte that of the v0.6.0-next commit, and
the vectors that existed before print the same lines (§16). What is new, each tagged below with
the step that brought it (*round-9*: the untagged commits between `2b5e305` and v0.5.15;
*v0.5.15*; *v0.5.16*):

- **Punch calls (v0.5.16).** A new frame, **PunchCall** (type `0x33`, §3.15), which a node sends
  to a relayed peer *through the relay*, as the payload of a Data frame on channel 1: "probe me at
  these addresses", sealed for the peer. The peer probes the listed addresses from its side of
  its NAT and answers with a call of its own (§10.2). Sent only to peers whose `client_version`
  in the map is a release ≥ `v0.5.16`; relays forward it like any payload and need no change.
- **A probe is answered and its source probed back (v0.5.16)**, so that the node that was probed
  moves to the path too (§10.3).
- **The best answering address is used, not the last (v0.5.16)**: addresses on a point-to-point
  subnet of the node first, then on another subnet of its own, then elsewhere, then by place in
  the list (§10.4). The candidate order of §11.7 puts point-to-point subnets first for the same
  reason.
- **A punch-confirmed address is where an idle peer's endpoint rests (v0.5.16)**, and a
  confirmation moves the endpoint at once instead of at the next look (§10.4, §11.5, §11.7).
- **Channel 1 (v0.5.16)** now carries "what a node would send to the peer's WireGuard port": a
  WireGuard datagram or a PunchCall. A delivered payload that starts with the relayproto magic
  is never handed to WireGuard (§3.1, §3.15, §11.6).
- **Relay defaults (round-9).** `RELAY_REQUIRE_BIND_CHECK` and `RELAY_REFUSE_ANY_RELAY_TICKETS`
  are now **on unless set to `false`** (§5.3, §6.5). The engine's behaviour for either value is
  unchanged.
- **Relay names are looked up off the tunnel (round-9)** while an exit node is in use, and a
  held exit keeps the sockets pinned while the map does not offer it (§11.9).
- **Channel 2 (round-9)** also carries the keyx Resp2 message (3477 bytes; `06`), sizes in §11.6.

This document is the wire contract between a **client** (`subspace` daemon) and a **relay**
(`relay serve`), and between two clients for hole punching. It also specifies the client's path
selection, since relay behaviour (freshness windows, status codes) only works with a client that
follows it. The coordinator side (relay tranche, enrollment, `POST /api/v1/relay/sync`, tickets
in the network map) is in `08-relay-coordinator.md`.

Sources: `core/relayproto/relayproto.go`, `core/api/api.go`,
`relay/engine/{engine,limit,usage,sync}.go`, `relay/cmd/relay/main.go`, `client/relaynet/
{relaynet,paths,magicsock,forwarder}.go`, `client/bypass/bypass.go`,
`client/bypass/lookup.go`,
`client/daemon/{apply,wiring,paths,sync,exit}.go`, `master/coord/netmap.go`, `master/ca/ca.go`. Tests: `core/relayproto/relayproto_test.go`,
`relay/engine/{engine,budget,revoke,bindcheck,limits,serves,small}_test.go`, `relay/cmd/relay/main_test.go`,
`client/relaynet/{frames,magicsock,paths,paths_traffic,relaynet,register,punch2,held,call}_test.go`,
`client/daemon/call_test.go`, `test/nat/run.sh` (scenario 11).
Deterministic frame vectors: [`vectors/relayproto/`](vectors/relayproto/) (§16).

The wire version is **2** (`"SR" 0x02`): every UDP frame between node and relay carries a
counter and a session MAC in **both** directions, punch probes are authenticated, and frames that
fail authentication are dropped without an answer. Optional features are agreed per
registration between node and relay (`caps`, §5.6) and per peer pair through the network map
(`api.Peer.caps`, §10.1), or by the release the map reports for the peer (`client_version`:
punch calls, §10.2). A receiver ignores a frame type it does not know; that holds for what a
relay delivers on channel 1 too, where a payload that starts with the magic is a frame of this
protocol and never the datapath's (`core/relayproto/relayproto.go:20-25`).

**What v0.6.0-next changed here (against v0.5.12).** No frame, byte layout, constant, status code or
registration field: `core/relayproto` and `relay/engine` were byte-for-byte those of v0.5.12, and
the vectors of §16 that existed then print the same output against `8b04653`. What changed around the protocol:

- **Relay tickets are still Ed25519**, signed by the master's `relay-ticket` key
  (`master/ca/ca.go:108-113,632-642`), while network maps are now signed with the sx1 suite
  (`06` §2.5); see §5.3.
- **Channel 2 now carries keyx messages** (`06` §3) in "SQ" frames: an Init (in its InitAuth
  envelope, 3486 bytes) and a Resp (3445 bytes) take 4 fragments of 1100 or 3 of 1200 bytes,
  Conf and Ack (43 bytes) one frame each. Every frame still fits `MaxPayload`; sizes through a
  relay are in §11.6.
- **Exit nodes.** While a node sends its internet traffic through an exit node, the relay
  manager's UDP socket and its TLS connections are pinned to the physical interface so that they
  stay off the tunnel (`client/bypass`; §11.6, §11.9 below).
- **No compatibility with v0.5.14 and earlier** (the releases before the redesign; §13). Relays
  enroll with the master under the new names and
  keys (`08`); the live deployment runs relays with `RELAY_REQUIRE_BIND_CHECK=true` and
  `RELAY_REFUSE_ANY_RELAY_TICKETS=true` (`deploy/next/install-relay.sh:110-114`; since round-9
  these are also what a relay does when neither is set, §6.5) and the master with
  `-withhold-from-old-clients`, so every session uses `bind-check`, every registration uses a
  per-relay bundle, and every peer in every map carries the `punch2` cap.

Short "(v0.5.8)"-style tags below name the release that introduced a rule; they are kept as
labels only. Tags up to "(v0.5.12)" name releases of the design before the redesign, whose
relay protocol this one continues; "(v0.6.0-next)" names the previous contract (upstream
`fded081`, which upstream never released under a version of its own); "(round-9)", "(v0.5.15)"
and "(v0.5.16)" are as above. v0.5.15 (`519639f`) is the first tagged release of the redesign
and changed nothing in this chapter. Every rule without a qualifier applies to `531a0a2`
(v0.5.18).

---

## 1. Overview (informative)

- A relay is an enrolled node of the built-in `relay` tranche. It has a node identity certificate
  `<name>.relay.<mesh_domain>` and is **not** a mesh peer (no mesh IP, no WireGuard peers).
- Each client keeps one **mutually authenticated TLS connection** to every relay in its network
  map. The first message on that connection is a JSON **registration** carrying the client's
  coordinator-signed **ticket bundle** (a bundle made for that relay, §5.7) and the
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
  keyx PSK exchange messages in "SQ" frames (channel 2, `06-suite-and-keyx.md` §3, §6). Both are
  also authenticated end to end. Since v0.5.16 channel 1 also carries punch calls (below), which
  are sealed end to end; the relay does not tell them from WireGuard datagrams.
- The relay answers unauthenticated **Echo** requests (STUN-like, padded so the reply is never
  larger than the request) so clients learn their public UDP mapping, and enforces a **daily
  egress cap**, a **per-owner share** of it and a **per-node rate**.
- Clients punch holes to each other with **Punch/Punch2** probes and **PunchAck** answers sent
  directly between nodes (never via the relay), MAC'd with a key derived from the two peers'
  WireGuard keys. Punch2 names the sender by a per-pair tag instead of its key and carries a
  timestamp.
- A probe only finds a path the prober can open. Since v0.5.16 a node therefore also sends a
  relayed peer a **punch call** *through the relay* (PunchCall, §3.15): its own addresses,
  sealed under a key of the pair. The peer probes them from its side of its NAT and answers with
  a call of its own, so both ends probe the other at the same moment (§10.2). Of the addresses
  that answer, the best is used (§10.4).

All relayproto UDP datagrams and stream frames start with the 3-byte magic `"SR" 0x02`, which
cannot be confused with a WireGuard message (first byte 1..4) or a PQ exchange frame (`"SQ"`), so
all three share one UDP socket (`core/relayproto/relayproto.go:16-18,47-51`, test
`TestDistinctFromOtherProtocols`).

---

## 2. Constants

| Name | Value | Meaning | Source |
|---|---|---|---|
| `Magic` | `0x53 0x52 0x02` (`"SR"`, version 2) | starts every frame | `core/relayproto/relayproto.go:51` |
| header length | 4 | magic (3) + type (1) | `core/relayproto/relayproto.go:97` |
| `KeyLen` | 32 | WireGuard (X25519) public key | `core/relayproto/relayproto.go:92` |
| `SessionLen` | 16 | session id | `core/relayproto/relayproto.go:93` |
| `MACLen` | 16 | truncated HMAC-SHA-256 | `core/relayproto/relayproto.go:94` |
| `TxIDLen` | 12 | echo/punch transaction id | `core/relayproto/relayproto.go:95` |
| `CounterLen` | 8 | frame counter (uint64 BE) | `core/relayproto/relayproto.go:96` |
| `NonceLen` | 8 | bind nonce (v0.5.8) | `core/relayproto/relayproto.go:250` |
| `echoPad` | 19 | zero bytes padding an Echo to the largest EchoReply | `core/relayproto/relayproto.go:124` |
| `bindPad` | 4 | zero bytes padding a BindCheck to the largest BindAck (v0.5.8) | `core/relayproto/relayproto.go:253` |
| `PunchTagLen` / `punchPad` | 8 / 4 | Punch2 tag; zero bytes padding a Punch2 (v0.5.8) | `core/relayproto/relayproto.go:628,631` |
| `PunchEpoch` | 1 h | how long a punch tag stays the same (v0.5.8) | `core/relayproto/relayproto.go:623` |
| `PunchWindow` | 2 min | how far a Punch2's time may be from the receiver's clock (v0.5.8) | `core/relayproto/relayproto.go:626` |
| `replayBits` | 1024 | replay window size (counters) | `core/relayproto/relayproto.go:360` |
| `MaxPayload` | 1500 | max forwarded payload bytes | `core/relayproto/relayproto.go:100` |
| `MaxStreamFrame` | 4096 | max stream frame (after registration) | `core/relayproto/relayproto.go:848` |
| `TCPKeepAlive` | idle 45 s, interval 45 s, 4 probes | TCP keep-alive both ends set on the node ↔ relay connection (v0.5.8; Go's default probes every 15 s) | `core/relayproto/relayproto.go:75`, `relay/engine/engine.go:740-742`, `client/relaynet/relaynet.go:516` |
| `maxRegisterFrame` (relay) | 65535 | max registration message | `relay/engine/engine.go:53` |
| session MAC key length | 32 | random bytes | `relay/engine/engine.go:647,654`, `client/relaynet/relaynet.go:585` |
| `BindFresh` (relay) | 60 s | a UDP binding is used this long after the Bind/Keepalive/BindCheck that last set or confirmed it | `relay/engine/engine.go:44` |
| `handshakeTimeout` (relay) | 3 s | TCP accept → TLS handshake done | `relay/engine/engine.go:47` |
| `registerTimeout` (relay) | 5 s | handshake done → registration read and reply written | `relay/engine/engine.go:48` |
| `streamQueue` (relay) | 512 frames | per-connection delivery backlog | `relay/engine/engine.go:56` |
| `writeTimeout` (relay) | 10 s | per stream write | `relay/engine/engine.go:57` |
| `maxPreHandshake` / `maxPerSource` / `maxPerSite` (relay) | 256 / 8 / 32 | connections before the handshake completes: total / per source (IPv4 address or IPv6 /64) / per IPv6 /48 (v0.5.8) | `relay/engine/engine.go:68-70` |
| `acceptRate`/`acceptBurst` (relay) | 4/s, 32 | new TCP connections per source (v0.5.8) | `relay/engine/engine.go:77` |
| `acceptSiteRate`/`acceptSiteBurst` (relay) | 16/s, 128 | new TCP connections per IPv6 /48 (v0.5.8) | `relay/engine/engine.go:78` |
| `maxConns` / `maxConnsPerNode` (relay) | 4096 / 4 | connections with a verified node certificate: total / per node id | `relay/engine/engine.go:61-62` |
| `DefaultNodeShare` (relay) | 0.25 | part of the daily cap the nodes of one owner may use together (env `RELAY_NODE_SHARE`) | `relay/engine/engine.go:80-82` |
| `DefaultNodeRate` (relay) | 12 500 000 B/s | egress one node may cause (100 Mbit/s); bucket `max(2 000 000, rate/4)` = 3 125 000 B | `relay/engine/engine.go:85-86,296` |
| `sourceRate`/`sourceBurst` (relay) | 20 000/s, 20 000 | UDP datagrams per source (IPv4 address or IPv6 /64): only datagrams that name no live session, fail its MAC (or are checked while their session's failures are over pace), and Echo from sources that are not a fresh binding | `relay/engine/engine.go:88-93` |
| `sessionRate`/`sessionBurst` (relay) | 20 000/s, 20 000 | UDP frames per session that name it (v0.5.11, §8.4) | `relay/engine/engine.go:94-97` |
| `failRate`/`failBurst` (relay) | 50/s, 100 | UDP frames per session that name it and fail its MAC; beyond this pace frames naming it are checked only within their source's budget (v0.5.11, §8.4) | `relay/engine/engine.go:98` |
| `echoRate`/`echoBurst` (relay) | 10/s, 20 | Echo answers per source, and per bound registration | `relay/engine/engine.go:99` |
| `echoAllRate`/`echoAllBurst` (relay) | 100/s, 200 | Echo answers of the whole relay to sources that are not a fresh binding (v0.5.8) | `relay/engine/engine.go:103` |
| `statusRate`/`statusBurst` (relay) | 20/s, 20 | Status frames per node, UDP and stream together | `relay/engine/engine.go:105` |
| `bindRate`/`bindBurst` (relay) | 2/s, 10 | BindAck answers per node (v0.5.8) | `relay/engine/engine.go:108` |
| `maxLimited` / `srcBuckets` (relay) | 65 536 / 16 384 | buckets per per-node limiter table / size of each per-source table | `relay/engine/engine.go:111-112` |
| relay maintenance tick | 5 s | sweep expired registrations + flush usage | `relay/engine/engine.go:555` |
| UDP receive buffer (relay) | 2048 bytes | longer datagrams are truncated (and then fail the MAC); the longest valid frame is 1577 | `relay/engine/engine.go:1035` |
| `keepaliveEvery` (client) | 20 s | one beat to every relay: BindCheck, or Bind + Echo | `client/relaynet/relaynet.go:40` |
| `udpFresh` (client) | 60 s | UDP path usable this long after an EchoReply or BindAck | `client/relaynet/relaynet.go:41` |
| `dialTimeout` (client) | 10 s | resolve+dial+TLS (shared by up to `maxDialAddrs` = 4 addresses); also registration deadline | `client/relaynet/relaynet.go:42-43` |
| reconnect backoff (client) | 2 s doubling to `maxBackoff` 60 s; back to 2 s only after a registration that lasted `minSession` = 1 min | per relay object | `client/relaynet/relaynet.go:44,81-85,446-472` |
| `minReregister` (client) | 1 min | a registration is not renewed for its expiry sooner than this after it was made (v0.5.8) | `client/relaynet/relaynet.go:82,723-725` |
| `unreachableFor` (client) | 5 s | after NotRegistered/Denied for a dst | `client/relaynet/relaynet.go:45` |
| `statusWindow` / `maxTracked` (client) | 10 s / 4096 | a NotRegistered/Denied counts only for a dst a frame went to within this window; per-relay table bound (v0.5.7) | `client/relaynet/relaynet.go:49-50` |
| `heardFor` (client) | 2 min | how long a relay's delivery from, or answer about, a peer is remembered (v0.5.8) | `client/relaynet/relaynet.go:53` |
| `maxExhausted` (client) | 25 h | upper bound on a LimitReached exclusion | `client/relaynet/relaynet.go:56` |
| `sendQueue` (client) | 256 frames | frames waiting for a relay's TLS writer; more are dropped (v0.5.7) | `client/relaynet/relaynet.go:59` |
| `stallHold` / `maxStallHold` / `stallForget` (client) | 1 min / 15 min / 1 h | a relay whose stream write timed out is ranked after the others this long, doubling (v0.5.7) | `client/relaynet/relaynet.go:63-65` |
| `maxRebinds` (client) | 3 | extra BindChecks per beat after an unconfirmed BindAck (v0.5.8) | `client/relaynet/relaynet.go:69` |
| re-register lead (client) | 30 s before `RelayRegistered.Expires`, or at half the registered bundle's life when a newer bundle waits | | `client/relaynet/relaynet.go:715-740` |
| re-register retry (client) | 5 s doubling to 60 s, after a failed re-registration, while the old one serves | | `client/relaynet/relaynet.go:796` |
| stream write deadline (client) | 5 s | per frame on TLS, in the writer goroutine | `client/relaynet/relaynet.go:74,666` |
| `handshakeLive` (client) | 150 s | a WG handshake this recent = path works | `client/relaynet/paths.go:22` |
| `tryDirectFor` (client) | 5 s | per direct candidate (without traffic counters, §11.5) | `client/relaynet/paths.go:23` |
| `tryRelayFor` (client) | 15 s | on relay before retrying direct; length of a pass-over round | `client/relaynet/paths.go:24` |
| `maxDirectTries` / `maxProbeCands` (client) | 4 / 8 | candidates walked / punched towards per peer | `client/relaynet/paths.go:25-26` |
| `punchHold` (client) | 15 s | relayed packets keep a fresh punched endpoint | `client/relaynet/paths.go:27` |
| `relayAvoidFor` / `maxRelayAvoid` / `passOverAfter` (client) | 10 min / 1 h / 3 | a relay passed over for a peer after 3 silent rounds (§11.4) | `client/relaynet/paths.go:31-33` |
| `answerWait` / `idleAfter` / `trickle` (client) | 3 s / 12 s / 8 s | traffic-based path selection (§11.7) | `client/relaynet/paths.go:41-47` |
| `quietProven` / `quietOther` (client) | 20 s / 13 s | unanswered sends before an endpoint with a session is given up (§11.7) | `client/relaynet/paths.go:58-59` |
| `probeSteps` / `probeBusy` (client) | 30 s, 1 min, 2 min, 5 min / 1 min | waits between punch rounds; the most between rounds while traffic is relayed | `client/relaynet/paths.go:73,75` |
| `copyFor` (client) | 1 s | relayed datagrams are also sent to a direct candidate this long (§11.8) | `client/relaynet/paths.go:1059` |
| path evaluation (client) | every 1 s while data passes, else event-driven (§11.5) | `pathLoop` | `client/daemon/paths.go:46-56,193-241` |
| PunchAck pacing (client) | 1/s burst 16 per peer; 2/s burst 16 per source; 1024 sources | (v0.5.8) | `client/relaynet/magicsock.go:21-25` |
| probe/echo bookkeeping expiry | 30 s (probes), 20 s (echoes) | | `client/relaynet/magicsock.go:653-657`, `client/relaynet/relaynet.go:918-922` |
| `MaxCallAddrs` | 8 | most addresses in a PunchCall (v0.5.16, §3.15) | `core/relayproto/relayproto.go:758` |
| `CallAnswer` | `0x01` | PunchCall flag: this call answers one and is not answered (v0.5.16) | `core/relayproto/relayproto.go:760` |
| PunchCall nonce / tag | 12 / 16 | ChaCha20-Poly1305 nonce and tag lengths (v0.5.16, §3.15) | `core/relayproto/relayproto.go:762-763` |
| PunchCall length | 42..194 | 42 + 7 per IPv4 address + 19 per IPv6 address (v0.5.16, §3.15) | `core/relayproto/relayproto.go:782-804` |
| `callRate` / `callBurst` (client) | 0.1/s, 3 | punch calls acted on per calling peer (v0.5.16, §10.2) | `client/relaynet/magicsock.go:30` |
| `reprobeAfter` (client) | 5 s | a probe sent to an address stands this long for one a peer's probe from there would ask for (v0.5.16, §10.3) | `client/relaynet/magicsock.go:414` |
| `calledFor` (client) | 5 s | after a peer's punch call, what its probes confirm counts whatever mode the peer is in (v0.5.16, §10.4) | `client/relaynet/paths.go:1444` |
| `rankStep` (client) | 16 | weight of the node's own view of an address over its place in a list (v0.5.16, §10.4) | `client/relaynet/paths.go:1440` |

Default listen ports (relay): UDP `:41900`, TLS `:443` (`relay/cmd/relay/main.go:227-228`).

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

`IsFrame(b)` is true iff `len(b) > 4` and bytes 0..2 equal the magic (`core/relayproto/relayproto.go:106-108`); a
4-byte frame (header only) is **not** a frame, and neither is any frame with another version byte
(e.g. `0x01`, relayproto version 1).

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
| `0x33` | PunchCall (v0.5.16) | node → node, **through a relay** | never a datagram or stream frame of its own: the payload of a Data / Deliver frame on channel 1 (§3.15) | ChaCha20-Poly1305 under the pair's call key of that direction, time (§3.15) |

(`core/relayproto/relayproto.go:54-68`.) A relay and a client MUST ignore a frame whose type they do not handle;
it is never an error and never closes a connection (`relay/engine/engine.go:1146-1211,916-918`,
`client/relaynet/relaynet.go:1014-1071`).

Channels (Data/Deliver): `0x01` = what a node would send to the peer's WireGuard port: a
WireGuard datagram or (v0.5.16) a PunchCall; `0x02` = PQ exchange message
(`core/relayproto/relayproto.go:78-81`). Any other channel value makes a Data frame malformed.
A relay does not look inside a payload on either channel. A **client** that receives a channel-1
payload for which `IsFrame` is true (more than 4 bytes, starting with the magic) MUST NOT hand it
to WireGuard: it is a PunchCall (§3.15, §10.2) or a frame of a type the client does not know,
which it drops (`client/relaynet/magicsock.go:477-495`, `client/daemon/wiring.go:331-355`; test
`TestPunchCallAuthenticated`).

Status codes (`core/relayproto/relayproto.go:84-89`): `1` LimitReached, `2` NotRegistered, `3` Denied,
`4` BadSession (semantics in §7).

### 3.2 Address encoding (`AddrPort`)

Used in EchoReply, BindAck and PunchAck, and for each address inside the sealed part of a
PunchCall (§3.15) (`core/relayproto/relayproto.go:918-954`):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | family: `4` or `6` |
| 1 | 4 or 16 | address bytes |
| 5 or 17 | 2 | port (uint16 BE) |

Total 7 bytes (IPv4) or 19 bytes (IPv6). The writer MUST unmap IPv4-mapped IPv6 addresses
(`::ffff:a.b.c.d`) and encode them as family 4. Any family byte other than 4/6, or a short
buffer, is malformed. The EchoReply parser ignores trailing bytes after the address; the BindAck
and PunchAck parsers require the address to end exactly where the MAC begins, and the PunchCall
parser requires the listed addresses to fill the sealed part exactly.

### 3.3 MAC

`MAC(key, msg) = HMAC-SHA-256(key, msg)[0:16]` (`core/relayproto/relayproto.go:170-174`). For a sealed frame,
`msg` is **every byte before the MAC**, including magic, type and counter. The MAC is appended as
the last 16 bytes. Verification MUST be constant-time (`hmac.Equal`, `core/relayproto/relayproto.go:315-321`).
For node ↔ relay frames `key` is the 32-byte session MAC key from `RelayRegistered.key`; for
punch frames it is the pair's punch key (§3.10).

### 3.4 Echo (`0x01`) — exactly 35 bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 12 | txid (random) |
| 16 | 19 | zero padding (`echoPad`); the relay does not check the padding's content |

A relay MUST ignore an Echo whose length is not exactly 35 (`core/relayproto/relayproto.go:127-145`). The padding
makes the Echo as large as the largest EchoReply, so a spoofed Echo cannot be amplified.

### 3.5 EchoReply (`0x02`) — 23 (IPv4) or 35 (IPv6) bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 12 | txid (copied from the Echo) |
| 16 | 7 / 19 | observed source `AddrPort` of the Echo, as the relay saw it (§3.2) |

Parser requires `len ≥ 16` and a valid address (`core/relayproto/relayproto.go:148-155`). EchoReply has no MAC.

### 3.6 Bind (`0x10`) and Keepalive (`0x11`) — exactly 44 bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 16 | session id |
| 20 | 8 | counter (node → relay) |
| 28 | 16 | MAC over bytes 0..27 |

(`core/relayproto/relayproto.go:208-222`.) The relay requires the length to be exactly 44 (`relay/engine/engine.go:1148`).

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

`SessionOf` (`core/relayproto/relayproto.go:301-312`) reads session id and counter of a UDP Bind, Keepalive,
BindCheck or Data of at least 44 bytes (any other type names no session); `ParseData`
(`core/relayproto/relayproto.go:332-354`) rejects: wrong type; (UDP) body shorter than 40 (session + counter +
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

The client parser (`core/relayproto/relayproto.go:436-448,520-553`) on UDP requires `len ≥ 4 + 8 + 16`, a valid
MAC, then body `≥ 33` and payload ≤ 1500; on the stream it requires body `≥ 33` and payload
≤ 1500. It does **not** validate the channel; the daemon ignores channels other than 1/2
(`client/daemon/wiring.go:331-355`).

### 3.9 Status (`0x22`)

UDP form, exactly 69 bytes; stream form, exactly 45 bytes:

| Offset (UDP) | Offset (stream) | Size | Field |
|---|---|---|---|
| 4 | — | 8 | counter (relay → node) |
| 12 | 4 | 1 | code (1..4) |
| 13 | 5 | 32 | dst the refused Data frame was for |
| 45 | 37 | 8 | resume_at: uint64 BE Unix seconds; `0` = none |
| 53 | — | 16 | MAC over bytes 0..52 (receiving node's session key) |

(`core/relayproto/relayproto.go:557-587`.) A parser MUST require the body (after counter and MAC on UDP) to be
exactly 41 bytes. The parser treats a `resume_at` of 0 **or ≥ 2⁶²** as "none"
(`core/relayproto/relayproto.go:583-585`).

### 3.10 Punch (`0x30`) — exactly 64 bytes; PunchAck (`0x31`) — 39 or 51 bytes

```
punch_key = HKDF-SHA256(ikm  = X25519(own WireGuard private key, peer WireGuard public key),
                        salt = min(WG_a, WG_b) ‖ max(WG_a, WG_b),   # the two public keys, bytewise order
                        info = "subspace-punch",                   # 14 bytes
                        L    = 32)
```

(`core/relayproto/relayproto.go:670-692`.) Both peers derive the same key; `PunchKey` fails (and the peer is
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

(`core/relayproto/relayproto.go:696-730`.) `ParsePunch` requires exactly 64 bytes; `ParsePunchAck` requires
`len ≥ 32` and the address to fill the space before the MAC exactly. A PunchAck names **no key**
(the prober knows whom it probed from the txid) and is never larger than the probe. PunchAck is
also the answer to Punch2 (§3.14).

Punch names the sender's WireGuard key in clear and its MAC covers no time, so a captured Punch
stays valid for as long as the pair's keys last. It is sent only to peers not known to speak
Punch2, and answered only from such peers (§10.1); on the live network, where every peer carries
the `punch2` cap, it is never sent.

### 3.11 TLS stream framing

On the TLS connection every message — the JSON registration, the JSON reply, and every relayproto
frame afterwards — is framed as:

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | length L (uint16 BE) of what follows |
| 2 | L | message |

(`core/relayproto/relayproto.go:858-864`.) `L = 0` is invalid. Limits:

- registration request (node → relay): the relay accepts `1 ≤ L ≤ 65535` (`relay/engine/engine.go:53,874`);
- every later frame in **either direction**: `1 ≤ L ≤ 4096` (`MaxStreamFrame`). The relay
  (`relay/engine/engine.go:909`, `relay/engine/engine.go:948-962`) and client (`client/relaynet/relaynet.go:818-836`) treat a violation as
  fatal and close the connection. The client also reads the **registration reply** with the 4096
  limit (`client/relaynet/relaynet.go:574-575`).

A sender MUST NOT frame a message of 0 or more than 65535 bytes. The framing function refuses it
(`ErrTooLong`, `core/relayproto/relayproto.go:858-861`; test `TestAppendStreamLength`), and a client
whose registration would exceed 65535 bytes (well over a thousand peers: each ticket dst costs
about 63 bytes after double base64) fails that registration attempt locally instead of sending
it (`client/relaynet/relaynet.go:563-569`).

*(informative; v0.5.18,* `core/relayproto/relayproto.go:866-915`*)* The relay's and the client's
stream writers send a frame together with the frames already waiting in the connection's queue:
as many as fit in 16 384 bytes (`StreamBatch`) go out in one write, the rest in the next; a
frame is never held back to fill a batch. The framing is unchanged, and it never did say where
TLS records or TCP segments end: a receiver MUST take frames by their length prefix from the
byte stream, however many arrive in one read.

### 3.12 Counters and the replay window

Node ↔ relay UDP frames carry a **counter** (`u64` BE) per session and per direction
(`core/relayproto/relayproto.go:157-167,405-415`):

- **node → relay** (Bind, Keepalive, BindCheck, Data): the client keeps one counter per
  registration, set to 0 when the registration is installed and incremented before each frame, so
  the first UDP frame of a registration carries 1 (normally the Bind or BindCheck sent right after
  registering). All four frame types share it (`client/relaynet/relaynet.go:626,843-866,893-897,1232-1236`).
- **relay → node** (Deliver, Status, BindAck over UDP): the relay keeps one counter per
  registration (`reg.tx`), incremented for each Deliver, Status or BindAck it sends to that node
  over UDP (`relay/engine/engine.go:245,1182-1183,1202-1203,1269-1270`); the first frame carries 1. The node
  checks all three against **one** window.

A receiver MUST verify the MAC **first** and only then pass the counter to a sliding window of
1024 (`Replay.Accept`, `core/relayproto/relayproto.go:373-400`, modelled on RFC 6479 / WireGuard):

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
`client/relaynet/relaynet.go:626,1076-1083`). Counter 0 is never used.

An implementation's window MUST terminate for every counter value, including 2⁶⁴−1: a loop that
clears `(last, ctr]` with a variable that wraps never ends there (`core/relayproto/relayproto.go:381-388`;
test `TestReplayLastCounter`; vector §16). A sender never reaches that counter in practice (2⁶⁴
frames) and MUST NOT wrap.

The same window type is used, per peer, for the time values of Punch2 probes (§10.1) and, in a
window of its own per calling peer, for the time values of punch calls (§10.2).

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

(`core/relayproto/relayproto.go:224-275,487-516`; tests `TestBindCheck`, vectors §16.) `ParseBindCheck` requires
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

(`core/relayproto/relayproto.go:602-666`; `"subspace-punch-tag"` is 18 bytes; test `TestPunch2`, vectors §16.)
`punch_key` is the pair's key of §3.10, so only the two peers can compute or recognise the tag,
and it changes every hour. `ParsePunch2` requires exactly 52 bytes. The receiver finds the sender
by the tag, then checks the MAC with that pair's key, then the time (§10.1). The answer is a
PunchAck (§3.10). The 4 padding bytes make the probe (52) at least as large as the largest
PunchAck (51).

### 3.15 PunchCall (`0x33`) — 42 to 194 bytes (v0.5.16)

A PunchCall is never sent as a UDP datagram or a stream frame of its own. It is the **payload**
of a Data frame on channel 1 (§3.7), which the relay delivers unchanged as the payload of a
Deliver frame (§3.8), on either transport. Semantics (when it is sent, what the receiver does)
are in §10.2.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | header: magic, type `0x33` |
| 4 | 8 | time: the sender's clock, Unix **milliseconds**, uint64 BE |
| 12 | 12 | nonce (random, fresh in every call) |
| 24 | 2 + a | sealed part: the ChaCha20-Poly1305 ciphertext of the plaintext below (same length as the plaintext) |
| 26 + a | 16 | tag (Poly1305) |

Plaintext of the sealed part:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | flags: bit 0 (`0x01`, `CallAnswer`) = this call answers one and MUST NOT be answered with a call; the other bits are not defined: a sender MUST send them as 0 and a receiver MUST ignore them |
| 1 | 1 | count: number of addresses that follow, 0..8 (`MaxCallAddrs`) |
| 2 | a | `count` addresses, each an `AddrPort` (§3.2: 7 bytes for IPv4, 19 for IPv6), **best first** |

```
call_key(S → T) = HMAC-SHA-256(key = punch_key(S, T),                     # §3.10, the pair's key
                               msg = "subspace-punch-call" ‖ WG_S)        # 19 bytes ‖ S's WireGuard public key (32)
                                                                          # all 32 bytes of the output

sealed ‖ tag    = AEAD_CHACHA20_POLY1305(key   = call_key(sender → receiver),    # RFC 8439 §2.8
                                         nonce = bytes 12..23 of the frame,
                                         aad   = bytes 0..11 of the frame (magic, type, time),
                                         plaintext = flags ‖ count ‖ addresses)
```

(`core/relayproto/relayproto.go:732-843`; test `TestPunchCall`; vectors §16.) Each direction of
a pair has its own key: a call S sent does not open as a call from T, so a call cannot be turned
round. The time is authenticated (it is additional data) but readable without the key, so a
receiver can check it before doing the work of opening the call (`PunchCallTime`).

- **Length.** `42 + a` bytes: 42 with no address, 49 with one IPv4 address, 194 with eight IPv6
  addresses. As a relay carries it: a UDP Data of 119..271 bytes, a UDP Deliver of 103..255, a
  stream frame of 81..233 including its length prefix (§3.7, §3.8, §3.11).
- **Builder.** MUST NOT list more than 8 addresses (`ErrTooLong`) or an invalid address
  (`ErrMalformed`); IPv4-mapped IPv6 addresses are written as IPv4 (§3.2). The nonce MUST be
  fresh for every call under a key; upstream draws 12 random bytes. Magic, type and time are in
  clear; the sealed part is not padded, so the length of a call follows from how many addresses
  of each family it lists.
- **Parser.** MUST reject a payload that is not a frame, has another type, or is shorter than 42
  bytes (malformed); one that does not open under the key (`ErrBadMAC`: any changed byte, a
  truncated frame, the other direction's key); a plaintext shorter than 2 bytes or with
  `count > 8`; an address with a family byte other than 4 or 6 or cut short; and any byte left
  after the last address. `count = 0` is well formed.
- The receiver finds the key by the **`src` of the Deliver frame**: a relay can name any peer
  there, and what says the call is that peer's is that it opens under `call_key(src → receiver)`.
  A PunchCall names no key and no tag itself.

---

## 4. UDP vs stream: what may be sent where

| Frame | Over UDP | Over the TLS stream |
|---|---|---|
| Echo / EchoReply | yes | no (relay ignores non-Data on the stream) |
| Bind / Keepalive | yes | no |
| BindCheck / BindAck | yes (`bind-check` sessions) | no (a client ignores a BindAck on the stream, `client/relaynet/relaynet.go:1061-1064`) |
| Data | UDP form (§3.7) | stream form (§3.7) |
| Deliver | UDP form, to the dst's bound UDP address | stream form |
| Status | UDP form, to the source address of the refused datagram | stream form, for Data received on the stream |
| Punch / Punch2 / PunchAck | node ↔ node only | no |
| PunchCall (v0.5.16) | only inside a Data / Deliver payload on channel 1, never as a datagram of its own (§3.15) | the same: inside a stream-form Data / Deliver payload |

A relay MUST ignore every node→relay stream frame that is not a well-formed stream-form Data
frame (`relay/engine/engine.go:908-922`), without closing the connection. A relay MUST silently ignore UDP
datagrams that are not frames, whose type it does not handle, or that fail authentication
(`relay/engine/engine.go:1064-1212`). A client MUST drop UDP Deliver/Status/BindAck frames that fail the MAC or
the replay window (`client/relaynet/relaynet.go:1015-1083`).

---

## 5. TLS connection and registration

### 5.1 TLS

- Transport: TCP to the relay's `tls` endpoint (`api.RelayEndpoint{transport:"tls"}`).
- **TLS 1.3 only** on both sides (`relay/engine/engine.go:335`, `client/relaynet/relaynet.go:518`).
- **Server name.** The client MUST send the SNI extension with `api.Relay.identity`
  (`<name>.relay.<mesh_domain>`; `client/relaynet/relaynet.go:527`). The relay presents its
  certificate, and sends its request for the client's (which names the mesh root), only when the
  ClientHello's server name equals one of its leaf certificate's DNS names (compared in lower
  case, one trailing dot ignored); otherwise the handshake fails before either is sent
  (`relay/engine/engine.go:338-356`; test `TestCertificateOnlyByName`).
- Relay server certificate: its node identity certificate chain (leaf + relay-tranche
  intermediate). The client MUST verify it against the **pinned mesh root** (from enrollment) as
  the only root and MUST verify the DNS name equals `api.Relay.identity`. The client then
  refuses the connection if the relay leaf's serial (lower-case hex, no leading
  zeros) is in the current map's `revoked_serials` (`client/relaynet/relaynet.go:517-528`,
  `client/daemon/wiring.go:265-272`; test `TestRevokedRelayRefused`). Standard Go verification
  also requires the serverAuth EKU (see `01-pki.md`).
- Client certificate: the node identity certificate chain (leaf + tranche intermediate)
  (`client/daemon/wiring.go:273-281`). The relay MUST require it and verify it against its pinned
  root only (`tls.RequireAndVerifyClientCert`, `ClientCAs` = root; `relay/engine/engine.go:333-337`), which in
  Go also requires the clientAuth EKU. The relay then extracts the identity with
  `api.ParseIdentity` (subject `O=subspace node`, `serialNumber` = node id, `OU=owner=…`,
  `OU=tranche=…`; `core/api/api.go:669-685`). If that fails the relay closes the connection
  **without any reply** (`relay/engine/engine.go:863-867`).
- Revocation: the relay refuses a registration whose client certificate serial
  is in the `revoked_serials` it got from the coordinator (`08` §4.3) with `certificate revoked`
  (§5.3 check 7), and drops live registrations whose serial becomes revoked (§5.5). It does not
  consult node status. It consults the certificate's **tranche id** when the
  coordinator gave it a `serves` list (§5.7). Any non-revoked node certificate chaining to the
  root (including another relay's) can open a connection; it can register only with tickets whose
  `src_node` is its own node id.
- **Connection budgets (relay;** `relay/engine/engine.go:717-846`, tests `TestPreHandshakeBudget`, `TestConnectionBudgets`,
  `TestAcceptPaced`, `TestPreHandshakeEvictionIsFair`):
  1. On TCP accept the relay computes the connection's **source** (the IPv4 address, or the IPv6
     /64; IPv4-mapped addresses unmapped) and, for IPv6, its **site** (the /48)
     (`relay/engine/limit.go:137-157`). It closes the TCP connection at once, without TLS, if (a) the source
     already holds 8 pre-handshake slots or the site 32, or (b) the source is over its pace of
     new connections (4/s, burst 32) or the site over its (16/s, burst 128).
  2. Otherwise the connection takes a slot of the **pre-handshake budget** (256 in total). If all
     256 are in use, the relay first closes one connection still in its handshake to make room:
     the oldest one of the source that holds the most slots (`relay/engine/engine.go:777-789`), so
     nobody holding idle connects open can lock every node out of registering.
  3. The TLS handshake must complete within **3 s** of the start of the connection's handler
     (`relay/engine/engine.go:852`); the pre-handshake slot is released when the handshake ends, successfully
     or not.
  4. With a verified certificate and parsable identity the connection takes a slot of the **main
     budget**: at most 4096 in total and **4 per node id**. If either is full the relay closes the
     connection without any reply (`relay/engine/engine.go:868-871`). Four per node lets a client hold its old
     registration while it registers new tickets on a second connection (§11.2).
  5. From then the registration must be read and the reply written within **5 s**
     (`relay/engine/engine.go:873`).
- The relay's accept loop survives errors other than its listener being closed
  (`relay/engine/engine.go:717-734`); informative.
- The client uses a 10 s deadline for DNS resolution + TCP connect + TLS handshake, then a
  separate 10 s deadline for writing the registration and reading the reply
  (`client/relaynet/relaynet.go:493-495,570`). It tries up to **4** of the addresses the `tls` host
  resolves to, in order, sharing what is left of the 10 s equally among those not yet tried
  (`client/relaynet/relaynet.go:533-549`; test `TestDialsEveryAddress`).
- **Socket pinning (v0.6.0-next).** The client dials with `Control: bypass.Control`
  (`client/relaynet/relaynet.go:514-516`): while the node uses an exit node, the TCP socket is
  bound to the physical interface that has the default route (§11.9), so the connection to the
  relay does not enter the tunnel it serves. Nothing of this is visible to the relay.

### 5.2 Registration request (node → relay)

Immediately after the handshake the client MUST send exactly one stream-framed (§3.11) JSON
object `api.RelayRegister` (`core/api/api.go:402-407`):

| JSON name | Type | Encoding | Required | Meaning |
|---|---|---|---|---|
| `tickets` | object | `SignedTickets` | yes | a bundle from the client's current network map, byte-for-byte: `NetMap.relay_tickets[<relay name>]` when the map has one for this relay, else `NetMap.tickets` (§5.7) |
| `tickets.payload` | string | std base64 (padded) of the JSON `Tickets` bytes | yes | signed bytes |
| `tickets.sig` | string | std base64 of a 64-byte Ed25519 signature | yes | signature over the raw payload bytes |
| `caps` | array of string | omitted when empty | no | relay protocol capabilities this node understands (§5.6). The v0.5.16 client always sends `["bind-check"]` (`client/relaynet/relaynet.go:563`) |

The client MUST send the `payload` bytes exactly as received from the coordinator (the signature
covers those bytes, not a re-encoding). The relay parses with Go `encoding/json` (unknown fields
ignored; field names matched case-insensitively).

If the relay cannot read this first frame (EOF, the 5 s deadline, `L = 0` or `L` > 65535), it
closes the connection **without a reply** (`relay/engine/engine.go:874-877`). Only the JSON parse failure of a
frame that was read gets the `malformed registration` reply (§5.3 check 0).

`Tickets` (the decoded payload, `core/api/api.go:367-376`):

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `src_node` | string | node id | the node the bundle was issued to |
| `src_key` | string | std base64 of 32 bytes | its WireGuard public key |
| `dsts` | array of string | std base64 of 32-byte keys; `[]` when empty | keys it may send to |
| `issued` | string | RFC 3339 (Go `time.Time`, UTC, nanoseconds) | clients use it for the half-life rule of §11.2; relays compare it between bundles of one key (§5.3 check 9, §8.2) |
| `expires` | string | RFC 3339 | end of validity (= map `lease_expires`) |
| `relay` | string | node id; omitted when empty | the node id of the one relay this bundle is for; absent/empty = any relay (refused by a relay unless it was started with `RELAY_REFUSE_ANY_RELAY_TICKETS=false`; round-9: refusing is the default) |

Example registration (inside the 2-byte length prefix; the keys inside the payload and the
signature are abbreviated, so this example does not verify):

```json
{"tickets":{"payload":"eyJzcmNfbm9kZSI6Im4xIiwic3JjX2tleSI6IkFBQUEuLi4iLCJkc3RzIjpbIkJCQkIuLi4iXSwiaXNzdWVkIjoiMjAyNi0xMS0yMFQwMzowMDowMFoiLCJleHBpcmVzIjoiMjAyNi0xMS0yMVQwMzowMDowMFoifQ==","sig":"q2Vm...64 bytes base64...=="},"caps":["bind-check"]}
```

### 5.3 Ticket validation (relay)

The relay MUST perform these checks, in this order, and refuse the registration at the first
failure with the given `error` string (`relay/engine/engine.go:606-695`):

| # | Check | Error string |
|---|---|---|
| 0 | the request JSON parses | `malformed registration` (`relay/engine/engine.go:882-883`) |
| 1 | the relay has a ticket public key (from coordinator sync or its cache) | `relay has no ticket key yet` |
| 2 | `Ed25519.Verify(k, payload, sig)` succeeds **and** the payload parses as `Tickets` JSON, for `k` the current ticket key or (v0.5.11) one of the `previous_ticket_keys` of the relay's configuration, tried in that order; keys must be exactly 32 bytes | `bad ticket signature` |
| 3 | `tickets.src_node == node id of the TLS client certificate` | `tickets are for another node` |
| 3a | (v0.5.8) `tickets.relay` is empty **or** equals the node id of the relay's own certificate | `tickets are for another relay` |
| 3b | (v0.5.11) `tickets.relay` is not empty, unless the relay runs with `RELAY_REFUSE_ANY_RELAY_TICKETS=false` (Go `strconv.ParseBool`; round-9: default **`true`**, it was `false` before; an unparsable value refuses to start; `relay/cmd/relay/main.go:199-221,245-248`; test `TestCompatSettingsDefaultOn`) | `tickets name no relay; update the client` |
| 4 | `now < tickets.expires` (relay clock) | `tickets expired` |
| 5 | `len(src_key) == 32` | `malformed tickets` |
| 6 | `src_key` is not on the denylist | `denied` |
| 7 | the client certificate's serial is not in `revoked_serials` | `certificate revoked` |
| 8 | (v0.5.8) the relay's `serves` list is empty **or** contains the tranche id of the client certificate (`OU=tranche=…`) | `this relay doesn't serve the node's tranche` |
| 8a | (v0.5.11) the key the bundle verified under is still accepted (a configuration applied since check 2 may have retired it) | `bad ticket signature` |
| 9 | (v0.5.11) no bundle for the same `src_key` with a later `issued` has been registered at this relay and is still unexpired | `tickets are older than ones already registered; use the newest` |

Notes:
- The signature is plain **Ed25519** (RFC 8032, 64 bytes) over the raw `payload` bytes, with **no
  context prefix**, by the master's relay-ticket key; the relay's ticket keys (`ticket_key`,
  `previous_ticket_keys`, `08` §4.3) are 32-byte Ed25519 public keys (`master/ca/ca.go:632-642`,
  `core/api/api.go:385-397`). v0.6.0-next did **not** move tickets to the sx1 suite: unlike the
  network map, which is now an sx1 signature with context `"subspace netmap"`
  (`core/api/api.go:260`; `06` §2.5), a ticket bundle is verified with Ed25519 alone.
- **What binds the ticket to the connection is check 3** (`src_node` = certificate node id), and
  check 3a binds it to the relay. The relay does not know node WireGuard keys;
  `src_key` is taken from the ticket and becomes the registration's key. `dsts` entries that are not 32 bytes are silently skipped
  (`relay/engine/engine.go:648-652`).
- **Newest bundle per key (v0.5.11).** A relay remembers, per `src_key`, the `issued` and
  `expires` of the newest bundle it registered (kept until that bundle expires, even after the
  registration ends; swept with the registrations) and refuses an older one (check 9). A bundle
  with the same `issued` passes. The coordinator issues a new bundle when the node's peers change,
  and the newer bundle may allow less; without the check a node could go on registering the old
  one until it expired (`relay/engine/engine.go:179-181,538-542,681-691`). The v0.5.16
  client registers a newer bundle as soon as it differs and never returns to an older one
  (§11.2), so it never meets this refusal; a client MUST NOT register a bundle older than one it
  has registered at the same relay.
- Check 3a compares with the node id in the certificate the relay currently serves with
  (`relay/engine/engine.go:194-216,614-617`).
- **Ticket keys.** The relay keeps the current ticket key and the coordinator's
  `previous_ticket_keys` (`08` §4.3: retired keys still accepted while a rotation overlaps). A
  registration remembers the key its bundle verified under; when a configuration is applied that
  accepts that key no longer, the registration is dropped and its TLS connection closed, and the
  node registers again with the bundle of its new map (`relay/engine/engine.go:381-450`).
- The `enabled` flag is **not** checked at registration: a disabled relay still accepts
  registrations (and answers Echo) but refuses Data with `Denied` (§8.2, `08` §7).

### 5.4 Registration reply (relay → node)

The relay MUST answer with one stream-framed JSON `api.RelayRegistered`
(`core/api/api.go:421-429`):

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `session` | string / null | std base64 of 16 bytes | session id (`null` on error) |
| `key` | string / null | std base64 of 32 bytes | session MAC key (`null` on error) |
| `expires` | string | RFC 3339 | = `tickets.expires`; `"0001-01-01T00:00:00Z"` on error |
| `error` | string | omitempty | non-empty means refused |
| `caps` | array of string | omitted when empty | (v0.5.8) the capabilities from the request that the relay will use with this session (§5.6) |

Success example (answering a client that listed `bind-check`):

```json
{"session":"q83vEjRWeJCrze8SNFZ4kA==","key":"3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","expires":"2026-11-21T03:00:00Z","caps":["bind-check"]}
```

Refusal example (the relay then closes the connection, `relay/engine/engine.go:887-894`):

```json
{"session":null,"key":null,"expires":"0001-01-01T00:00:00Z","error":"certificate revoked"}
```

A client MUST treat a non-empty `error` as refusal, and MUST treat `session` ≠ 16 bytes or `key`
≠ 32 bytes as a malformed answer (`client/relaynet/relaynet.go:582-587`). After a successful reply both sides
clear the deadline and the connection carries relayproto frames (§3.11) until either side closes
it. If writing the reply fails, the relay drops the new registration (`relay/engine/engine.go:895-902`).

The relay MUST NOT write any relayproto frame on the stream before the registration reply: the
client parses the first frame it reads as `RelayRegistered` JSON. (The relay makes the registration
visible to forwarding before writing the reply, so Deliver frames for the new registration may be
queued meanwhile; its stream writer starts only after the reply is written, `relay/engine/engine.go:692-701,
894-904`.) The registration's UDP session is likewise live before the reply, so a Bind or
BindCheck that overtakes the reply is accepted.

### 5.5 Session id, key and lifetime

- The relay MUST generate the 16-byte session id and the 32-byte MAC key from a CSPRNG for every
  successful registration (`relay/engine/engine.go:653-654`). Both counters (§3.12) start fresh with it.
- A registration is keyed by `src_key`. **The newest registration for a key wins**: an existing
  registration for the same key is removed and its TLS connection closed (`relay/engine/engine.go:692-701`);
  its session id stops working at once (its UDP frames are then silently dropped, §6.1).
- A registration ends when: its TLS connection closes (`relay/engine/engine.go:906,939-944`); its tickets
  expire (`now ≥ expires`; swept every 5 s, `relay/engine/engine.go:528-550`, and checked on every use,
  `relay/engine/engine.go:1133,1241,1247`); it is superseded; its key becomes denylisted; its client
  certificate serial becomes revoked; the relay's `serves` list stops including its
  tranche; or the ticket key its bundle verified under is no longer accepted (all
  dropped at once on config apply, `relay/engine/engine.go:414-432`; tests
  `TestRevokedCertificates`, `TestServes`).
- The relay holds no state for a node after the registration ends, except egress accounting
  (§9), kept per owner for the cap day, and the `issued`
  time of the key's newest bundle until that bundle expires.

### 5.6 Capabilities

`RelayRegister.caps` lists the optional relay protocol features the node understands;
`RelayRegistered.caps` lists those of them the relay will use **with that session**
(`core/api/api.go:402-429`). Exactly one capability exists at v0.5.16 (the `compact` capability
that docs/relay.md plans is not built, §14):

| Name | Meaning |
|---|---|
| `bind-check` | UDP bindings are confirmed before use: the node sends BindCheck instead of Bind/Keepalive, the relay answers each with a BindAck, and delivers over UDP only to an address that echoed its nonce (§6.5). The BindAck's observed address replaces the unauthenticated Echo for this session |

Rules:

- A relay MUST list in its reply only capabilities that the request listed and that it will
  apply; it MUST ignore names it does not know. The relay grants `bind-check` to
  every session that asks for it (`relay/engine/engine.go:657-661`).
- A client MUST use a capability's frames and rules for a session **iff** the reply for that
  session lists it (`client/relaynet/relaynet.go:629-632`), and MUST ignore names it did not ask for or does not
  know. The agreement is per registration: a re-registration negotiates again, and the bind
  nonce starts again at all zero.
- A session whose reply lists no capability runs without `bind-check` (Bind + Echo, §6.1–6.3).
  A relay MUST still serve a request without `caps` that way (unless `RELAY_REQUIRE_BIND_CHECK`
  is on, §6.5; round-9: it is on unless set to `false`), but a client SHOULD always ask for
  `bind-check`: a relay with default settings requires it for UDP deliveries.

### 5.7 Per-relay tickets and served tranches

Coordinator side in `08` §5 and §6; map fields in
`04` §7.1–§7.2. What binds relay and client:

- **Per-relay bundles.** The coordinator sends, next to `NetMap.tickets`, a map
  `NetMap.relay_tickets` from relay **name** to a `SignedTickets` whose `relay` field is that
  relay's node id and whose `dsts` are only the peers in tranches that relay serves
  (`core/api/api.go:327-338`, `master/coord/netmap.go:92-119,244-285`). A client MUST register at
  a relay with that relay's bundle when the map has one, else with `NetMap.tickets`; a relay for
  which the map has neither is not connected to (`client/relaynet/relaynet.go:241-290`; test
  `TestPerRelayTickets`). The purpose: a relay learns no more of a node's peers than it may
  carry traffic for, and a bundle is of no use at another relay (check 3a).
- **Served tranches, relay side.** A relay whose configuration from the coordinator carries a
  non-empty `serves` (tranche **ids**) MUST refuse (check 8), and drop when the list changes
  (§5.5), registrations of nodes whose certificate tranche id is not listed
  (`relay/engine/engine.go:381-452`). An empty list means every tranche.
- **Served tranches, client side.** `api.Relay.serves` in the map lists the tranche **names** a
  relay serves (empty = all; `core/api/api.go:346-356`). It lists only those of
  them the node sees — its own tranche and the tranches of peers the map names — so it is
  non-empty whenever the relay's list is, and never names a tranche foreign to the map
  (`master/coord/netmap.go:267-273`); the relay's own configuration (`08`) has the full list. A client MUST NOT choose a relay for a
  peer when (a) the relay's `serves` is non-empty, the peer's tranche (`api.Peer.tranche`) is
  known and it is not listed, or (b) the bundle the client registered at that relay parsed and
  does not list the peer's key in `dsts` (`client/relaynet/relaynet.go:1284-1294`,
  `client/daemon/apply.go:418-420,482-487`; test `TestUsableServes`). The relay would answer
  every such frame with Denied, having learned whom the node talks to. A peer whose tranche the
  map does not give (a reply-only peer, see `04`) passes test (a).

---

## 6. UDP binding, Keepalive and Echo

### 6.1 Bind / Keepalive semantics (relay)

On a UDP Bind or Keepalive the relay (`relay/engine/engine.go:1090-1163`):

1. requires a known session id, the registration not expired, a valid MAC with that session's
   key, then length exactly 44; **otherwise it drops the datagram silently**. The counter is passed to the session's replay window (§3.12) and a frame it
   rejects is dropped;
2. if the session did **not** agree on `bind-check`, the relay does **not** require it
   (it was started with `RELAY_REQUIRE_BIND_CHECK=false`, §6.5), and the counter is greater than the counter of the
   Bind/Keepalive that last set the binding: sets the registration's UDP binding to the
   datagram's source address (IPv4-mapped addresses unmapped) and `lastSeen = now`. A delayed,
   reordered Bind from an old address cannot take the binding back.

Bind and Keepalive are **processed identically**; the distinction is advisory. A binding is
**fresh** while `now − lastSeen < 60 s` (`BindFresh`). The relay sends deliveries to a node's UDP
binding only while it is fresh (§8).

In a `bind-check` session a relay MUST NOT let a Bind or Keepalive set or refresh the binding
(the counter is still consumed); see §6.5.

**Interop note (security):** a Bind proves the session, not that its source address wants the
traffic. In a session without `bind-check` (one whose request did not list the capability) the
relay delivers to whatever source address an authenticated
Bind came from, but only on a relay whose operator set `RELAY_REQUIRE_BIND_CHECK=false`; with
the default (round-9) such a session has no UDP binding at all (§6.5).

### 6.2 Client binding behaviour

- In a session **without** `bind-check` a client MUST send **Bind** to the relay's UDP endpoint
  immediately after registering (and after every re-registration) and then every 20 s while
  registered (`client/relaynet/relaynet.go:755,805,843-873,905-932`). In a session **with** `bind-check` it MUST
  send BindCheck instead (§6.5) and MUST NOT rely on Bind or Keepalive.
- **Interop note:** the v0.5.16 client never sends `Keepalive` (`0x11`); without `bind-check` it
  repeats `Bind` every 20 s, each with the next counter. Relays MUST accept both. docs/relay.md
  says "Bind + Keepalive"; the client sends Bind only.
- Bind/BindCheck is sent from the socket whose NAT mapping should receive deliveries: the
  WireGuard socket on the userspace datapath; the relay manager's own ephemeral UDP socket on the
  kernel datapath (§11.6). Both are pinned to the physical interface while an exit node is in use
  (§11.9).
- **Which UDP address.** The client resolves the `udp` endpoint's host and uses, for a
  TLS connection that reached address T: T itself if the `udp` host also resolves to it, else
  the first resolved address of T's family, else the first resolved address (unmapped). Before
  any TLS connection succeeded it uses the first resolved address. When the address changes,
  what was learned at the old one (UDP works, RTT, mapping) is discarded
  (`client/relaynet/relaynet.go:500-513,553-555,595-617`).

### 6.3 Echo / EchoReply

- A relay MUST answer a well-formed Echo (exactly 35 bytes) with an EchoReply carrying the same
  txid and the source address the Echo arrived from, sent to that address, **subject to rate
  limits** (`relay/engine/engine.go:1071-1089`; tests `TestEcho`, `TestEchoBudget`): if its source
  address and port is the fresh UDP binding of a registration, it takes from that
  registration's own Echo bucket (10/s, burst 20) only; otherwise from the per-source budget
  (20 000/s, burst 20 000), the per-source Echo budget (10/s, burst 20) **and** the relay-wide
  Echo budget (100/s, burst 200). Beyond any of them it is dropped silently.
  Echo needs no registration, works while the relay is disabled, and is **not** counted against
  the cap.
- A client sends an Echo with a fresh random txid to each relay's UDP endpoint right after
  registering and every 20 s (as soon as the UDP endpoint resolved, **whether or not it is
  registered**), except while it holds a registration with `bind-check` at that relay, when it
  sends none (`client/relaynet/relaynet.go:843-873`). It remembers `(txid → relay, send time)`; entries older
  than 20 s are discarded on the next tick (`client/relaynet/relaynet.go:918-922`).
- On an EchoReply matching an outstanding txid the client (`client/relaynet/relaynet.go:947-970`):
  1. MUST ignore it unless its source address and port equal the UDP address of the relay the
     Echo went to (compared unmapped) (test `TestEchoReplyFromRelayOnly`);
  2. in a registered `bind-check` session, learns **nothing** from it (the BindAck is the
     authenticated source of the same facts);
  3. otherwise records `udpOK = now`, `rtt = now − sent`, `mapped = observed address`.
  EchoReplies are not authenticated.

### 6.4 NAT classification (client)

`Manager.Mapped()` (`client/relaynet/relaynet.go:1368-1405`): over all relays that have reported a mapping, collect
the distinct mapped `AddrPort`s and the relays' UDP host IPs. Result:

| Condition (in order) | `nat` |
|---|---|
| fewer than 2 distinct relay host IPs, or fewer than 2 relays with a mapping | `unknown` |
| exactly one distinct mapping | `endpoint-independent` |
| otherwise (mappings differ in address or port) | `symmetric` |

The mappings and classification are reported to the coordinator in `SyncRequest.mapped` and
`SyncRequest.nat` **only on the userspace datapath** (`client/daemon/sync.go:211-213`); on the
kernel datapath the echo socket is not the WireGuard socket, so both fields are omitted. The
client never reports `none`. A mapping comes from an EchoReply (§6.3) or, in a `bind-check` session,
from the `observed` address of an authenticated BindAck (§6.5). Once learned it is kept until
the relay object is replaced (when the relay's name, identity or endpoints change or it leaves
the map; new tickets, priority or `serves` alone do not replace it, §11.2) or the relay's UDP
address changes (§6.2). **Coordinator:** the master offers a node's reported
mappings to its peers as direct candidates when the node reports `nat = endpoint-independent`:
an IPv4 mapping only if it is on the address the node's syncs come from, an IPv6 mapping only if
it is in the /64 of the sync address or of an endpoint the node
reports (`04-netmap-and-policy.md`; `master/coord/netmap.go:500-529`, `master/coord/coord.go:162-202`).

### 6.5 Confirmed bindings (`bind-check`)

Upstream findings #100 and #36. In a session that agreed on `bind-check` (§5.6):

**Relay** (`relay/engine/engine.go:1162-1188`, `relay/engine/engine.go:589-602`; tests `TestBindCheckConfirms`,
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

**Client** (`client/relaynet/relaynet.go:843-903,1061-1070`; tests `TestBindCheckSession`, `TestRebindBounded`):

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

**`RELAY_REQUIRE_BIND_CHECK`** (relay; `relay/cmd/relay/main.go:199-221,245`,
`relay/engine/engine.go:128-135,1157`; tests `TestRequireBindCheck`, `TestCompatSettingsDefaultOn`):
environment variable parsed with Go's
`strconv.ParseBool` (an unparsable value refuses to start). **Round-9: the default is `true`**
(it was `false` at v0.6.0-next); the relay's behaviour for either value did not change. When true, a session
**without** `bind-check` gets no UDP binding at all: its Bind/Keepalive are ignored and its
deliveries go on its TLS stream; its UDP Data is still accepted. A client that does not ask
for `bind-check` is then served on its TLS stream only. Only with
`RELAY_REQUIRE_BIND_CHECK=false` do such sessions keep the unchecked binding of §6.1.
`deploy/next/install-relay.sh:110-114` still writes both settings as `true` for every relay it
installs, and the environment file that `relay install` writes lists both, commented out, as
`=false` lines for a network that still has clients from before v0.5.8
(`relay/cmd/relay/install.go:90-97`). A relay started with either setting `false` says so at
start (a warning in its log; its "relay serving" line carries `require_bind_check` and
`refuse_any_relay_tickets`; `relay/cmd/relay/main.go:297-303`); informative.

---

## 7. Status codes

| Code | Name | Sent by relay when | resume_at | Client reaction (`client/relaynet/relaynet.go:1050-1060,1086-1117`) |
|---|---|---|---|---|
| 1 | LimitReached | forwarding would exceed the daily cap (or cap = 0), or the daily share of the sending node's owner (§9) | when the counter next resets (§9) | mark relay exhausted until `min(resume_at, now + 25 h)`; excluded from `Usable` |
| 2 | NotRegistered | dst has no live registration on this relay | 0 | if believed (below): mark dst unreachable via this relay for **5 s** |
| 3 | Denied | relay disabled; src or dst denylisted; dst ∉ sender's ticket `dsts`; dst's registered bundle is newer than the sender's and doesn't list the sender (§8.2) | 0 | if believed (below): mark dst unreachable via this relay for 5 s |
| 4 | BadSession | an authenticated Data frame whose registration was superseded or expired by the time it is forwarded | 0 | clear `udpOK` (fall back to TLS), drop the registration and close the TLS connection to re-register |

The `dst` field is always the refused Data frame's dst. Statuses are sent **only in answer to an
authenticated Data frame** (UDP frames that passed MAC and replay checks, or stream Data). A relay
MUST NOT answer a frame that fails authentication (unknown session, bad MAC, replayed or
too-old counter, wrong length, expired registration): they are dropped silently
(`relay/engine/engine.go:1060-1063,1090-1146`; test `TestBadSession`). Over UDP, BadSession can therefore only arise from a race (the registration
superseded or expired between authentication and forwarding); on the stream it arises for Data
still arriving on a superseded connection.

A relay MUST NOT send a Status on success, for malformed frames (after authentication), for
frames dropped by the per-node rate limit (§8.4), for queue-full drops, or for Echo. UDP Status
frames go to the source address of the refused datagram, are MAC'd with the **sender's** session
key and carry the relay's next relay→node counter for that registration (`relay/engine/engine.go:1199-1210`).
Stream Status frames go on the connection that carried the refused Data (`relay/engine/engine.go:923-935`).
Both are limited, **from one bucket**, to 20/s (burst 20) per node id; a Status over that budget
is not sent (and consumes no counter; test `TestStreamStatusPaced`). A client MUST NOT depend on
receiving one Status per refused frame.

A client matches a UDP Deliver/Status/BindAck to a relay by comparing the datagram's source with
each relay's UDP address (IPv4-mapped unmapped) and ignores it if none matches
(`client/relaynet/relaynet.go:971-992`); it then requires a valid MAC under that relay's **current** session key
and a counter its replay window accepts (`client/relaynet/relaynet.go:1015-1083`; test
`TestSpoofedRelayFramesDropped`). A relay MUST therefore send every UDP EchoReply, Deliver,
Status and BindAck **from the address and port of its advertised `udp` endpoint** (the relay writes
everything through its single listening socket, `relay/engine/engine.go:1051-1058`). **Interop note:** the
relay binds the wildcard address (`:41900`) by default; on a multihomed host the kernel may pick
a different source address for replies than the one the `udp` endpoint resolves to; clients
then silently drop every UDP Deliver, Status, BindAck and EchoReply, the relay's UDP path never
comes up (no `udpOK`, no confirmed binding) and everything runs on the TLS stream. Operators
SHOULD bind the advertised address (`--udp ADDR:PORT`).

**Which Statuses a client believes (upstream findings #34, #35;**
`client/relaynet/relaynet.go:1055-1059,1096-1108,1120-1150`; test `TestStatusFloodBounded`**).** A client MUST
ignore a NotRegistered or Denied unless (a) `dst` is one of its current peers and (b) it sent a
frame for `dst` to that relay within the last 10 s. It keeps at most 4096 marked destinations per
relay (expired entries are pruned first; if the table is still full the Status is ignored). A
relay could otherwise make a node keep an entry per frame it sends, for keys the node never
talks to. LimitReached and BadSession are acted on whatever their `dst`.

**Interop note:** the client reacts to **any** authenticated BadSession (UDP or stream),
whatever its `dst`, by closing its TLS connection; it reconnects after its per-relay back-off
(§11.2).

**Interop note:** a LimitReached whose `resume_at` is 0 (or ≥ 2⁶²) sets the exhaustion time to
"none", so it excludes the relay for no time at all (`client/relaynet/relaynet.go:1090-1095`). Relays MUST send
the time the counter resets.

---

## 8. Forwarding

### 8.1 Accepting Data

- **UDP Data** (`relay/engine/engine.go:1090-1146,1189-1211`): the relay authenticates the datagram
  (session known, registration not expired, MAC valid) within the budgets of §8.4 — the
  session's own budget for a frame naming a live session, the per-source budget otherwise —
  then parses it
  (§3.7; a malformed frame is dropped silently) and passes its counter to the window; any
  failure → silently dropped. The source address of a Data datagram is **not**
  checked against, and does not update, the binding.
- **Stream Data** (`relay/engine/engine.go:908-936`): parsed in stream form; malformed → ignored. The sender is
  the registration of that connection.

### 8.2 Decision order (`relay/engine/engine.go:1239-1273`)

For a Data frame from registration `src` to key `dst`, the relay MUST evaluate, under one lock:

1. `src` is no longer the current registration for its key, or `now ≥ src.expires` →
   **BadSession**.
2. relay not enabled, **or** `src.key` denylisted, **or** `dst` denylisted, **or** `dst` ∉
   `src`'s ticket `dsts` → **Denied**. (Coordinator tickets include reply-only peers, so peer
   sets in bundles are mutual.)
3. no registration for `dst`, or it has expired → **NotRegistered**.
3a. `dst`'s registered bundle was issued **after** `src`'s (`issued`, §5.2) and does not
   list `src.key` in its `dsts` → **Denied**. Peer sets are mutual: the pair has left the policy,
   and the sender's bundle is out of date. A pair removed from the policy therefore stops at the
   relay as soon as either side registers its new bundle, not when the other side's old one
   expires (`relay/engine/engine.go:1250-1256`). A client receiving this Denied treats it as any Denied (§7).
4. If `dst` has a valid UDP binding and `now − dst.lastSeen < 60 s`: the frame is a UDP Deliver
   of `61 + len(payload)` bytes; charge that many bytes (§8.4 order); if the rate limit refuses →
   drop silently; if the share or the cap refuses → **LimitReached**; else increment `dst.tx`
   and send `Deliver(dst session key, dst.tx, src.key, channel, payload)` to the binding. (In a
   `bind-check` session the binding is by construction a confirmed one, §6.5.)
5. Otherwise (no fresh binding): the frame is a stream Deliver; charge `2 + 37 + len(payload)`
   bytes; same refusals; else enqueue on `dst`'s TLS stream. If the stream's 512-frame queue is
   full or closed, the frame is dropped and the charge **refunded** (cap and share; the
   rate-limit tokens are not returned); no Status is sent (`relay/engine/engine.go:1281-1305`).

The relay MUST forward payload and channel byte unmodified and MUST NOT forward to a destination
other than `dst`. A node may send to itself only if its own key is in its tickets (the coordinator
never includes it).

(Informative: the decision and the counter are taken under the relay's lock and the
Deliver's MAC is computed and the datagram written after it is released; counters are still
unique per session.)

### 8.3 Delivery path choice

The delivery path is chosen per frame, by the **destination's** binding freshness only, regardless
of how the source sent. A client MUST therefore accept Deliver frames both on UDP (at the
address it bound) and on its TLS stream. A client MUST drop deliveries whose `src` is not one of
its current peers (upstream finding #19; `client/relaynet/relaynet.go:1046`,
`client/daemon/wiring.go:285`; test `TestUnknownSourceDropped`).

### 8.4 Rate limits (relay)

Per frame, `takeLocked` (`relay/engine/engine.go:1310-1329`) applies, in this order:

1. **Per-node rate:** a token bucket per sending node id, refilled at `NodeRate` bytes/s
   (default 12 500 000) with capacity `max(2 000 000, NodeRate/4)` (default 3 125 000). A frame
   whose size exceeds the tokens left is **dropped silently** (no Status, nothing counted), like
   congestion. `NodeRate` is not configurable from the command line or environment at v0.5.16.
2. **Per-owner share:** if `NodeShare < 1`, the bytes today of all
   nodes with the sender's owner (the `owner=` of the node certificate; a certificate without an
   owner counts on its own node id) plus this frame may not exceed `floor(cap × NodeShare)`;
   otherwise → **LimitReached**, and `cap_reached_total` is incremented. `NodeShare` comes from
   `RELAY_NODE_SHARE` (default `25%`, §9). Byte counts are kept in memory per owner, reset at
   the cap-day boundary and lost on restart (`relay/engine/engine.go:258-266,1310-1337`).
3. **Daily cap** (§9) → **LimitReached**.

Other limits:

- **UDP frames are charged to their session first.** A datagram is looked up by the
  session it names before anything is charged (`relay/engine/engine.go:1090-1146`):
  - one that names no live session (unknown, expired, or no session field) takes a token from
    its source's budget (IPv4 address or IPv6 /64; 20 000/s, burst 20 000) and is dropped;
  - one that names a live session takes from that session's frame budget (20 000/s, burst
    20 000). While the session's MAC failures are within their pace (50/s, burst 100) that is
    all; while they are beyond it (someone who knows the session id sending junk under it), the
    frame must also find a token: (v0.5.18) **if it comes from the address and port the session
    is bound to** (§6.1, §6.5) and the binding was refreshed within the last 60 s (`BindFresh`),
    in a second budget of the session's own (20 000/s, burst 20 000); from anywhere else, in its
    source's budget, as before;
  - a frame that then fails the MAC returns its session token, takes from the session's failure
    budget and (if it didn't already) from its source's budget, and is dropped silently.

  So a flood from a forged copy of a node's address cannot take the node's own frames away. A
  node that keeps to the relay's other limits never meets the session budgets. The budget for
  the bound address (v0.5.18; `relay/engine/engine.go:252,1110-1131`) is there because the
  binding is set only by the node's own authenticated frames, while the source budget is shared
  by everything behind one address: up to v0.5.17, whoever had seen a session id and sat behind
  the same NAT as the node (no forging needed) could keep that budget empty with junk under the
  id, and the node's own UDP frames were then dropped unchecked. A relay SHOULD NOT let frames
  that only share a node's source address take away the checks of the frames from its bound
  address;
- Echo as in §6.3;
- per node id: Status 20/s (burst 20) over UDP and stream together (§7); BindAck 2/s (burst 10)
  (§6.5);
- connection budgets and the pace of new connections (§5.1); the 512-frame per-stream queue; the
  10 s stream write timeout (a stalled reader's connection is closed, `relay/engine/engine.go:1002-1015`); frame
  size limits.

Limiter tables (`relay/engine/limit.go:11-133`; test `TestSourceLimiterCantFill`): the per-node tables hold at
most 65 536 keys; a new key arriving when the table is full (after pruning buckets that have
refilled, at most once a second) is refused. The per-**source** limiters (all UDP, Echo, new
connections per source and per /48) are fixed tables of 16 384 buckets indexed by a keyed hash of
the source, so they cannot fill and shut out sources not yet seen; sources that hash alike share a
bucket (upstream finding #59).

---

## 9. Daily egress cap and per-owner share (relay)

Source: `relay/engine/usage.go`, `relay/engine/engine.go:305-320,507-571,1310-1337`.

- **Configuration:** `RELAY_DAILY_CAP` (default `1GB`), `RELAY_NODE_SHARE` (default `25%`) and
  `RELAY_DAY_UTC_OFFSET` (default `+09:00`), parsed at start
  (`relay/cmd/relay/main.go:232-244`).
  - Cap grammar: trim, upper-case; optional suffix `TB`(10¹²) `GB`(10⁹) `MB`(10⁶) `KB`(10³) `B`(1)
    (decimal units); the number is a base-10 unsigned integer or a non-negative float (result
    truncated); spaces between number and unit allowed (`"2 kb"` = 2000). `0` refuses all
    relaying. Overflow (> about 1.8×10¹⁹) is an error, and so are `NaN` and infinities, which `strconv.ParseFloat` accepts (`relay/engine/usage.go:19-47`).
  - Share grammar (`relay/cmd/relay/main.go:541-556`): trim; a number with an optional `%` suffix
    (`25%` = 0.25, `0.25` = 0.25); MUST be `> 0` and `≤ 1` (else the relay refuses to start;
    `NaN` is refused too). `100%` / `1` disables the
    per-owner limit.
  - Offset grammar: `Z` or `UTC`, or `±HH`, `±HHMM`, `±HH:MM` with `HH ≤ 14`, `MM ≤ 59`. Fixed
    offsets only; IANA zone names are rejected (`relay/engine/usage.go:51-77`).
- **What counts:** only bytes the relay sends in **Deliver** frames: the whole UDP Deliver frame
  (`len(Deliver)` = 61 + payload; IP/UDP headers not counted), and `2 + len(Deliver)`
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
  cumulative and never resets) (`relay/engine/usage.go:138-173`, `relay/engine/engine.go:309-312`). **The
  cap day only moves forward** (`relay/engine/usage.go:109-173`; test `TestCapDayNeverGoesBack`): while
  the clock is *before* the stored day (it stepped back across a midnight, or was wrong at a
  restart), bytes keep counting against the stored day and the counter resets only when the
  clock has passed that day; the relay logs this once. But
  (`relay/engine/usage.go:96-101,145-155`, `relay/engine/engine.go:316-318`)
  the stored day is believed only while its start is at most one day after the clock. A day
  further ahead came from a clock that was wrong (bad RTC, wrong NTP answer) and would have left
  one day's cap for every day until the clock caught up: the counter is moved to the clock's day,
  **keeping the bytes counted so far**, and the relay logs it. The systemd unit `relay install`
  writes starts after, and wants, `time-sync.target` (`relay/cmd/relay/install.go:34-35`).
- **Warning (informative):** a log line once per day when bytes reach 80 % of the cap.
- **Persistence:** `usage.json` = `{"day","bytes","cap_reached_total"}` in the state directory,
  written atomically (temp file, fsync, rename, directory fsync) **every 5 s if changed** and on
  shutdown; loaded at start, so a restart within the same day resumes the counter (test
  `TestUsagePersistsAcrossRestart`). Up to 5 s of counting can be lost on a crash. Per-node counts
  are not persisted.
- The usage is reported to the coordinator with every relay sync (`08` §4).

---

## 10. Hole punching (node ↔ node)

Source: `client/relaynet/magicsock.go`, `client/relaynet/paths.go:1236-1468`,
`client/daemon/paths.go:243-287`, `client/daemon/wiring.go:298-312,357-407`.

This section and §10.1 are the probes a node sends on its own; §10.2 (punch calls, v0.5.16) is
how a relayed peer is asked to probe back, §10.3 what a node does about the address a probe came
from, and §10.4 which of the addresses that answered is used.

- Only the **userspace datapath** punches: its WireGuard socket is wrapped by `relaynet.Sock`,
  which demultiplexes relayproto frames (magic) from WireGuard and answers probes. A
  Linux node with no public address on any interface uses the userspace datapath by
  default so that it can punch (`client/daemon/daemon.go:1859-1879`; `-kernel` overrides; see
  `05-datapath.md`).
- Every control frame's source address is **unmapped** (`::ffff:a.b.c.d` → `a.b.c.d`) before it is
  used (`client/relaynet/magicsock.go:267-270`; test `TestPunchConfirmsOnDualStackSocket`), or IPv4
  hole punching does not complete on a dual-stack socket.
- **Virtual sources are dropped (upstream finding #57).** A datagram arriving on the
  socket whose source address is inside `fd73:7562:7370::/48` (§11.6) MUST be dropped before any
  other handling: only what a relay delivered may carry such a source inside the daemon
  (`client/relaynet/magicsock.go:239-247`; test `TestSockDropsVirtualSources`).
- **Responder, Punch (`0x30`):** a node receiving a well-formed Punch (exactly 64 bytes) on its
  WireGuard socket MUST answer only if `from` is one of its **current peers**, that peer is
  **not** known to speak Punch2 (§10.1), and the MAC verifies under
  `punch_key(own key, from)`; it then sends, to the datagram's (unmapped) source address,
  `PunchAck(txid = the Punch's txid, observed = that source address)` MAC'd with the same key,
  subject to the pacing of §10.1 (`client/relaynet/magicsock.go:272-285,348-410`). Anything else gets **no
  answer** (test `TestPunchAuthenticated`), so a scanner learns nothing, not even the node's
  WireGuard key. After answering, the node may probe the source address in turn (§10.3).
- **Responder, Punch2 (`0x32`):** §10.1.
- **Prober:** for every peer in relay mode whose next round is due (§10.1), the node sends one
  probe with a fresh random txid from its WireGuard socket to each of up to **8** of that peer's
  direct candidates, in their arranged order (§11.7) (`client/daemon/paths.go:270-286`,
  `client/relaynet/paths.go:1293-1379`,
  `client/relaynet/magicsock.go:638-686`): Punch2 if the peer is known to speak it, else Punch with
  `from` = its own WireGuard key. Outstanding probes older than 30 s are forgotten. Each
  outstanding probe is remembered with the peer, the address it went to, when, and (v0.5.16)
  the **rank** of that address (§10.4). The same round carries a punch call to a peer that takes
  one (§10.2). Probes are also sent outside the rounds: to the addresses of a peer's punch call
  (§10.2) and to the address a peer's probe came from (§10.3).
- **Confirmation:** a PunchAck counts only if its txid matches an outstanding probe, its (unmapped)
  source address equals the address probed, and its MAC verifies under the probed peer's punch
  key (`client/relaynet/magicsock.go:320-340`; test `TestForgedPunchAckIgnored`). Then the probe is forgotten and
  the address, with its rank, is offered to the path selector as **confirmed** for that peer;
  whether it is taken is §10.4 (until v0.5.15: taken iff the peer was still in relay mode, the
  last answer replacing any earlier one). The `observed` field of PunchAck is not used by the client.
- Kernel-datapath nodes neither send nor answer probes (the kernel owns their WireGuard socket
  and drops non-WireGuard datagrams); they look for direct paths by other means (§11.8). They
  send no punch calls and drop the ones they are sent (§10.2).

### 10.1 Punch2: tagged probes, pacing and backoff

Upstream finding #58 (a Punch names the sender's static key on every network it crosses and can
be replayed for as long as the keys last).

**Which form (`client/daemon/apply.go:101-130,415-417`, `client/relaynet/magicsock.go:272-285,638-686`; tests
`TestProbeFormFollowsThePeer`, `TestPunchFormsInterop`, `TestPeerCapsChooseForms`).** A peer is
*known to speak Punch2*:

- **when the map is caps-aware** — any peer in it carries a non-empty `caps` list
  (`04`; `api.Peer.caps`) — iff the peer's `caps` contains `punch2`. A peer without it gets the
  old form even if its `client_version` is a release ≥ v0.5.8.
- **otherwise** (a map in which no peer has caps) iff the `client_version` the network map gives
  for it is placed at or after `v0.5.8` by `release.Since` (`client/daemon/apply.go:101-103`;
  00 §9.2): a release `vX.Y.Z` ≥ v0.5.8 or, **from v0.5.17**, a build made after one
  (`vX.Y.Z-N-g<commit>`, with or without `-dirty`). Strings that can't be ordered (empty, `dev`,
  a bare hash, any other suffix) count as older. **Note:** a release build reports its tag
  (`v0.5.18`). A build made by `scripts/deploy-next.sh` reports
  `git describe --tags --always --dirty` (`scripts/deploy-next.sh:48`): the tag at the tagged
  commit, `vX.Y.Z-N-g<commit>` (and `-dirty`) anywhere else. Up to v0.5.16 such a build counted
  as older than every release, here and in the master's own version checks
  (`master/coord/netmap.go:347-357,387-389`), so an untagged node got neither Punch2 nor punch
  calls from its peers; from v0.5.17 it counts as its release, on both sides.
  The same version rule, with `v0.5.16`, decides whether a peer is sent punch calls (§10.2);
  no cap stands in for it there.

**On the live network every peer carries both caps.** The master runs with
`-withhold-from-old-clients` (`deploy/next/install-master.sh:190`), and then gives `punch2` and
`pq-large-fragments` to every peer in every map, whatever version it reports
(`master/coord/netmap.go:194-195,216,347-357`). Every map is therefore caps-aware and every peer
speaks Punch2. Without that flag the master gives the caps only to a bare reply-only entry and to
a live peer that sent a session token and reports a *release* ≥ v0.5.8 — not to a build
reporting `vX.Y.Z-N-g…` — so two such nodes would fall back to Punch and the 1100-byte PQ
cut; both still work. (Round-9 added a third peer cap, `pq-resp-tag`, which the master gives
only on the peer's own report; it concerns the key exchange, `06`, and nothing in this chapter
but the message sizes of §11.6.)

Then:

| Peer per the map | Probe sent to it | Its Punch (`0x30`) | Its Punch2 (`0x32`) |
|---|---|---|---|
| known to speak Punch2 | Punch2 | **not answered** | answered |
| anything else | Punch | answered | answered |

A client that the master gives the `punch2` cap (on the live network: every client) therefore
MUST send Punch2, and MUST answer Punch2, toward peers known to speak it: they send it nothing
else and do not answer its Punch. A client SHOULD apply the same table to its own peers (a Punch
from a peer that sends Punch2 is a copy of an old probe), and MUST read `caps` as above.

(v0.5.16) Two kinds of probe do not take their form from the "Probe sent to it" column: the
probes that follow a peer's punch call are always Punch2 (§10.2 step 6), and a probe sent back
to the address a probe came from has the form of the probe that was answered (§10.3). Which
probes are *answered* is always by the table.

**Responder (`client/relaynet/magicsock.go:286-319,420-449`; test `TestPunch2Answered`).** On a well-formed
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
per further candidate (`client/relaynet/magicsock.go:559-569,664-684`). Since v0.5.16 the
punch calls a node sends a peer (§10.2) take their time values from the same per-peer sequence,
so no value is used twice toward a peer in either kind of frame; the receiver keeps the two
kinds in separate windows. (Upstream forgets the last value of every peer when it holds 4096 of
them; informative.) A node whose clock is more than 2 minutes from a
peer's gets no answers from it. (The PQ exchange asked the same of clocks up to v0.5.16; from
v0.5.17 it asks it only of the first exchange of a run, within 1 h, `06` §7.5. A pair whose
clocks drift apart while their PSKs renew keeps a working tunnel but can no longer punch.)

**Pacing of PunchAcks (`client/relaynet/magicsock.go:18-25,348-410`; test `TestPunchAcksPaced`).** Per answering
node: 1/s (burst 16) per peer, and 2/s (burst 16) per source (IPv4 address or IPv6 /64) of the
probe; at most 1024 sources are tracked (buckets that have refilled are dropped when the table is
full; if none has, a probe from a new source is not answered). A probe over either pace is not
answered; for a Punch2 its `time` value has been consumed by step 4. A prober MUST NOT assume
every valid probe is answered.

**Rounds (`client/relaynet/paths.go:69-75,1270-1379`; tests `TestProbeRoundsBackOff`, `TestRoundsCarryCalls`).** For a peer in relay mode
with candidates — or (v0.5.16) with none, if it is a peer that is sent punch calls (§10.2) —
rounds are 30 s, 1 min, 2 min, then 5 min apart while none is answered. The
backoff starts over (next round at once) when the peer's candidate lists change, when the
network changes or the machine wakes (`Kick`, `client/daemon/netwatch.go:181`), and when the
peer leaves relay mode. *Starting the rounds over* below means: the schedule goes back to its
first step and, if the next round was more than 30 s away, it is due at once; a round that is
30 s away or less stays where it is (`roundsAgain`, `client/relaynet/paths.go:1282-1289`; tests `TestCallAfterSilenceStartsRoundsOver`, `TestOwedRoundDoesNotBackOff`). The
rounds start over:

- on a valid probe **from** the peer (one that was answered). A peer that keeps probing therefore
  brings one round soon and then rounds 30 s apart, not a round per probe;
- (v0.5.17) on a punch call from the peer (§10.2) that comes after a silence longer than any wait
  between rounds — the longest wait plus a minute, **6 min** (`roundsGap`,
  `client/relaynet/paths.go:1453-1471`): the peer started its search over (it restarted, moved
  or came back to the relay). Calls closer together than that are the peer's own rounds going on
  and change nothing, so two nodes that have no direct path do not hold each other at the first
  wait for good;
- (v0.5.17) when the peer, while relayed, moves from one relay to another (the relay it was
  carried by went away, or was passed over, §11.4), at most once per 6 min, so relays that trade
  places don't keep the rounds at the first wait (`client/relaynet/paths.go:1077-1105`).

(v0.5.17) The wait grows only with a round that went out — one with a probe in it, or a call.
A round that had nothing to send (no candidate to probe, the call owed because the peer was not
yet heard through the relay) leaves the step where it is, and the owed call, when it goes out at
a later look, counts as that round (`client/relaynet/paths.go:1331-1385`). At v0.5.16 such a
round lengthened the next wait, so a peer reached only by calls was first called after 1 min
instead of 30 s.

A peer whose WireGuard traffic went through a relay within the
last minute is probed at least once a minute regardless. The daemon asks for the rounds that are
due at every look of its path loop (§11.5), so a round goes out up to one look after it is due.

None of this is on the wire beyond when probes and calls are sent; a client SHOULD follow it
(informative where it says how upstream keeps time).

### 10.2 Punch calls (v0.5.16)

Source: `core/relayproto/relayproto.go:732-843`, `client/relaynet/magicsock.go:27-30,477-636`,
`client/relaynet/paths.go:1310-1379,1442-1468`, `client/daemon/paths.go:270-286`,
`client/daemon/wiring.go:298-312,331-407`, `client/daemon/apply.go:264,415-417`. Tests
`TestPunchCall`, `TestPunchCallOpensThePathFromBehind`, `TestPunchCallAuthenticated`,
`TestPunchCallNeedsItsParts`, `TestRoundsCarryCalls`, `TestCallAddrs`, `TestCallFilter`;
`test/nat/run.sh` scenario 11.

A probe finds only a path the prober can open. Two kinds of pair had none and stayed on a relay
for good, even on one switch or one machine (informative):

- a peer behind a NAT or firewall that lets in nothing it did not begin (a container on a bridge
  network, a guest behind its host, a stateful firewall): it is reached at no address it reports;
- a peer that may only answer this node: it is given none of this node's addresses in its map
  (`04`), so it never probes.

A **punch call** is how the node on the relay asks for the probes to come the other way. It
tells the peer, through the relay, the addresses the caller is at; the peer probes them with
Punch2 from its side of its NAT; a probe that gets out and is answered is a direct path. The
peer answers a call with a call of its own, so that both ends probe the other's mapping at the
same moment, with addresses no map listed. The frame is §3.15.

**Which peers are sent calls.** A node sends punch calls to a peer iff all of:

1. the node runs the userspace datapath, whose socket answers the probes that follow (a
   kernel-datapath node sends none: kernel WireGuard owns the port the probes would come to);
2. the `client_version` the network map gives for the peer is placed at or after `v0.5.16` by
   `release.Since` — the version rule of §10.1, with no cap standing in for it
   (`client/daemon/apply.go:101-103,415-417`): a release ≥ `v0.5.16` or, from a v0.5.17 sender
   on, a build after one such as `v0.5.16-3-g…`. An empty version, `dev`, or `v0.5.15-9-g…`
   gets no calls (a v0.5.16 sender also sends none to a build string);
3. the peer is in relay mode (§11.5, §11.7).

**No capability gates punch calls**: neither `RelayRegister.caps` (§5.6; the relay is not
involved) nor `api.Peer.caps`. The map carries a peer's `client_version` only while the
coordinator hears from that peer and, where the coordinator withholds the details of reply-only
entries (`-withhold-from-old-clients`, `04`), only for a peer this node may open connections to
or uses as its exit node (`master/coord/netmap.go:195-216`). A node that may only answer a peer
therefore has no version for it and never *begins* a call to it; it answers that peer's calls
(below), which is all the exchange needs.

**When (sender).** A call goes with a round of §10.1 for the peer, at most one per round:

- A round carries the call only if the peer was **heard through the relay**: the relay last
  chosen for the peer (§11.4) delivered a frame from it, or answered a believed
  NotRegistered/Denied about it (§7), less than 150 s ago. A call goes through the relay to a
  peer that is there, and gives this node's addresses to a peer it is talking to and to no other.
- A round that comes before that (the first one does: the session is only being opened through
  the relay then) sends its probes, if the peer has candidates, and leaves the call **owed**. An
  owed call is sent at the first later look at which the peer has been heard, without waiting
  for the next round. Leaving relay mode cancels it.
- A peer with no candidate to probe has its rounds for the call alone.
- Nothing is sent if the node has no address to list, cannot derive the pair's punch key
  (§3.10), or has no usable relay for the peer (§11.4); the call is not owed then, and the next
  round tries again.

**What a call lists (`client/daemon/wiring.go:369-407`, `client/daemon/daemon.go:912-934`; test
`TestCallAddrs`).** `flags = 0`; `time` = the next value of the per-peer sequence of §10.1; and
the addresses a peer may reach this node at, best first, at most 8:

1. the addresses of the node's interfaces that are up and not loopback — leaving out link-local
   and loopback addresses, `100.64.0.0/10`, and IPv4 addresses with a /32 prefix — each with the
   node's **WireGuard listen port**, IPv4-mapped addresses unmapped, duplicates dropped:
   - first those on a **point-to-point subnet** (an IPv4 /30 or /31, an IPv6 /126 or /127: a
     link between this node and one other machine),
   - then the others;
   - within each group the source address of the default route first (the address the OS picks
     for an IPv4 UDP socket connected to a documentation address; nothing is sent), then the
     rest in interface order;
2. then up to **2** of the distinct mappings relays showed the node (§6.3–§6.5: the observed
   address **and port** of its Echo or BindCheck, IPv4-mapped unmapped), leaving out any that is
   already listed.

**Mappings only, for a marked peer (v0.5.18;** `client/daemon/wiring.go:302-310`,
`client/relaynet/magicsock.go:531-538`, `client/relaynet/paths.go:146-151`**).** For a peer whose
map entry has `call_mapped_only: true` (04 §5, §8.3: a gate host that may not open connections to
this node, and to which the map gives none of this node's addresses) part 1 is left out: the
call lists the up to 2 mappings of part 2 and nothing else, and with no mapping known it lists
nothing and is not sent. This holds for every call to that peer, the unasked ones and the
answers to its own calls (step 6 below) alike. A client that knows the field MUST apply it; one
that does not lists its interface addresses to every peer, as every client did up to v0.5.17.

The interface addresses are cut to `8 − (number of mappings listed)`, so the mappings always
have their place. Example (test): interfaces `10.88.0.1/16`, `10.0.0.10/24` (default route),
`10.255.0.1/30`, `10.89.0.1/16`, WireGuard port 41820, mapping `203.0.113.64:29277` → the call
lists `10.255.0.1:41820`, `10.0.0.10:41820`, `10.88.0.1:41820`, `10.89.0.1:41820`,
`203.0.113.64:29277`.

**How it is sent (`client/relaynet/magicsock.go:517-557`).** As the payload of a Data frame on
channel 1 to the peer, through the relay §11.4 chooses for it, over UDP or the TLS stream as
§11.3 decides for any frame. Like a PQ message, and unlike a WireGuard datagram, a call does
not count as a send for path selection (§11.7), and it is never copied to a direct candidate
(§11.8). A relay treats it as any channel-1 payload (§8): the same decision order, Status codes,
rate limit and cap; a call that is refused or dropped is not repeated before the next round.

**Receiving a call (`client/relaynet/magicsock.go:571-636`; test `TestPunchCallAuthenticated`).**
A Deliver on channel 1 whose payload is a frame (`IsFrame`, §3.1) of type `0x33`, with `src` a
current peer (§8.3), is handled by a userspace-datapath node as follows, **in this order**; a
call that fails a step is dropped without any answer:

1. **A current peer.** `src` is a current peer and the node can derive `punch_key(own, src)`
   (§3.10).
2. **Time, before opening.** The frame is at least 42 bytes and
   `|time − own clock in Unix ms| ≤ 120 000`.
3. **Opening.** The call opens under `call_key(src → self)` (§3.15). A call delivered under
   another peer's name, a call the node itself would send delivered back to it, and a call with
   any byte changed all fail here.
4. **Once.** `time` is passed to a replay window (§3.12, 1024 wide) kept **per calling peer**,
   apart from the window for that peer's Punch2 probes; a value already taken, or 1024 or more
   below the highest taken from that peer, fails.
5. **Pace.** A token bucket per calling peer: 0.1 per second, burst 3 (three calls in a row,
   then one per 10 s). A call over the pace is dropped; its `time` value has been consumed by
   step 4.
6. **Probes.** The node notes that the peer called now (§10.4), then keeps, of the listed
   addresses, those it would take as that peer's candidates from a map (§11.1: valid, port not
   0, not unspecified, multicast, loopback or link-local, not inside the mesh's ranges, not a
   relay path address in `fd73:7562:7370::/48`, not in `0.0.0.0/8`, not `255.255.255.255`;
   IPv4-mapped unmapped; duplicates dropped; the caller's order kept; none at all on a node
   that has not yet applied a map and so does not know the mesh's ranges), and sends **one Punch2**
   (§3.14, §10.1) from its WireGuard socket to each of them, in that order, with consecutive
   `time` values. It sends Punch2 **whatever the map says of the caller** — never the old Punch
   form: a peer that sends calls understands Punch2, and the map says nothing of a peer the node
   may only answer. The probes are outstanding probes like those of a round (§10): remembered
   for 30 s with their rank (§10.4), confirmed only by an authenticated PunchAck from the
   address probed.
7. **Answer.** If bit 0 of `flags` is clear, the node sends the peer a PunchCall of its own with
   `flags = 0x01`, listing its own addresses as above and sent as above — whether or not step 6
   left any address to probe, and whatever version the map gives for the caller. Nothing is
   sent if the node has no address to list or no usable relay for the peer. A call with bit 0
   set MUST NOT be answered with a call.

The node acts on a call in whatever mode it holds the peer (`relay`, `direct` or `punched`):
a call comes through a relay, so that is where the peer is sending, and the node's own view may
be a look behind. A receiver MUST perform steps 2–5 before sending anything, and MUST NOT send
a probe to an address the filter of step 6 leaves out. At most 8 probes follow a call, so at
most 24 in a burst and 8 per 10 s afterwards per calling peer. (Upstream keeps the windows and
buckets of at most 4096 calling peers and clears the table when it is full; informative.)

**The exchange (informative).** F is on a relay with G; G is behind a NAT that F's probes do
not get into.

1. F's round: probes to G's candidates, if it has any, and `PunchCall(flags 0, F's addresses)`
   through the relay.
2. G checks the call (steps 1–5), sends a Punch2 to each of F's addresses — each leaves through
   G's NAT, which now lets F's answer in — and `PunchCall(flags 1, G's addresses)` through the
   relay.
3. F answers each of G's probes that arrives with a PunchAck to the address it came from (§10.1)
   and, G being relayed, probes that address in turn (§10.3). F also acts on G's call: it probes
   the addresses G listed.
4. G takes the PunchAcks as confirmations: F called within the last 5 s, so they count even if
   G's own view does not have F in relay mode yet (§10.4), and G's endpoint for F moves to the
   best address that answered. G
   answers F's probe, which its NAT lets in from the address G has just sent to.
5. F takes G's PunchAck as a confirmation of the address G's probes came from — an address no
   map lists — and moves to it.

Both ends are then on the direct path, and WireGuard keeps its session (§11.5).

**Kernel datapath.** A kernel-datapath node sends no calls (above) and MUST drop a channel-1
payload that is a relayproto frame instead of writing it to kernel WireGuard
(`client/daemon/wiring.go:339-341`): it could not send the probes from the WireGuard port.

**Peers and relays that do not know type `0x33`.**

- **Relays of any version** forward a call as the opaque channel-1 payload it is: nothing to
  implement, nothing negotiated. `relay/engine` did not change. A relay can read the type byte
  and the time of a call and its length, nothing else; it cannot make a call that opens or turn
  one round (§3.15).
- **A peer on v0.5.15 or older, or whose version the map does not show at or after
  `v0.5.16`,** is never sent a call, so nothing changes for it: it is probed as in §10.1 and
  stays on the relay where those probes find no path. Should such a client be delivered a call
  all the same, upstream's older clients treat the payload as a WireGuard datagram: the
  userspace device discards it (its first byte is `0x53`; a WireGuard message begins with 1..4)
  and the kernel-datapath forwarder does not pass it (§11.6); no answer, no error.
- **A third-party client** that reports a release ≥ `v0.5.16`, or (to v0.5.17 peers) a build
  version after one, as its `client_version` (`04`) will be sent calls. It MUST then at least drop channel-1 payloads that begin with the magic without
  handing them to WireGuard and without error (§3.1), and SHOULD implement the receiving side
  above. One that reports no such version is never called.

**What an implementation without punch calls loses.** Both ends need them: the caller must send
the call and answer the probes, the called node must act on it. Without them at either end the
pair behaves as at v0.5.15: it still works, through the relay, and it leaves the relay only if
one end's own probes (§10.1) or copies (§11.8) find a path. The two kinds of pair named at the
top of this section stay relayed for good.

**What stays on a relay with them (informative).** Two peers that are both behind such a NAT
with nothing between them that either can open — two containers on different bridge networks of
one host: neither probe gets in, and their shared public address would need the router to
hairpin.

**What a call discloses (informative).** A node's interface addresses and mappings, to a peer it
is exchanging traffic with through a relay — including a peer that may only answer it, to which
the map itself gives none of them (`04`). To the relay: a call's type, time and length
(§3.15), and none of the addresses.

### 10.3 Probing back the address a probe came from (v0.5.16)

Source: `client/relaynet/magicsock.go:348-414`, `client/relaynet/paths.go:1381-1408`; test
`TestProbeFromAnUnlistedAddressIsProbedBack`.

When a node has **answered** a valid probe of peer P (it sent the PunchAck of §10/§10.1; a
probe refused by the pacing starts nothing) that came from address A (unmapped), it sends one
probe to A itself, in the form of the probe it answered (Punch2 for a Punch2, Punch for a
Punch), iff both hold:

1. by P's state, first match:

   | P's state | Probe A? |
   |---|---|
   | a confirmation is pending for P (§10.4) that is A itself, or whose rank is ≤ `rank(A, 0)` | no |
   | mode `punched` | iff A is not P's current endpoint and `rank(A, 0)` is lower (better) than the rank of that endpoint |
   | mode `relay` | yes |
   | anything else (`direct`, unknown peer) | no |

2. no outstanding probe to P at A was sent within the last 5 s.

The probe is an outstanding probe like any other, with rank `rank(A, 0)`; its PunchAck confirms
A (§10.4). For a peer behind a NAT, A is the address its NAT made for this path, which no map
lists: this is how the node that was probed moves to the path too, without waiting for the peer
to send something over it. A probe goes back only for an address better than what is already
confirmed or in use, so two nodes do not keep each other probing. A client SHOULD do the same;
nothing in it is visible to a peer but one more probe, which the peer answers under §10.1.

### 10.4 Which answering address is used (v0.5.16)

Source: `client/relaynet/paths.go:1236-1268,1410-1468`, `client/relaynet/paths.go:619-627,793-810`;
tests `TestConfirmedTakesTheBestAddress`, `TestArrangePutsPointToPointFirst`. Local behaviour:
nothing here is on the wire. It is specified because it decides which of several working paths
a pair ends up on.

A round's probes are answered within a moment of each other, in no order that means anything.
Until v0.5.15 the last answer won; now every probe has a **rank** and the best answering address
is used.

```
rank(addr, i) = view(addr) × 16 + min(i, 15)            # lower is better

view(addr) = 0   if addr is inside a point-to-point subnet of one of this node's interfaces
                 (IPv4 /30 or /31, IPv6 /126 or /127)
             1   if it is inside another subnet of one of this node's interfaces
             2   otherwise (also while the node does not know its interfaces)

i          = the 0-based place of addr in the list it was probed with:
             a round's candidates in their arranged order (§11.7),
             the addresses of a peer's call after the filter of §10.2 step 6, in the caller's order,
             0 for an address probed back (§10.3)
```

`addr` is compared unmapped; the subnets are the node's interface subnets of §11.1. The lists
come from different hands, and the view is what makes their places comparable: a path over this
node's own cable or LAN is taken before one that leaves them, whoever listed it and wherever.

**Taking a confirmation.** When a PunchAck confirms address A with rank r for peer P (§10),
first match:

| # | Condition | Result |
|---|---|---|
| 1 | P is not a current peer | ignored |
| 2 | a confirmation is already pending for P with rank ≤ r | ignored (the pending one stays) |
| 3 | P is in mode `punched` | taken iff r is lower than the rank of P's current endpoint, or r equals it and a punch call from P arrived within the last 5 s |
| 4 | P is in mode `relay`, or a punch call from P arrived within the last 5 s | taken |
| 5 | otherwise | ignored |

A confirmation that is taken becomes the pending one for P (replacing a worse one), and the
path loop is woken to evaluate at once (§11.5) instead of at its next look, which on a node
that only answered a call may be 30 s away.

**Moving.** At the next evaluation a pending confirmation moves P — endpoint = A, mode
`punched`, the rank of the endpoint = r, pending cleared — when P is in mode `relay` or
`punched` or the datapath's endpoint for P is its relay endpoint (by traffic, §11.7), or by
§11.5 rule 1 (without traffic counters). A is then also remembered as **the endpoint that last
answered**, where an idle peer's endpoint rests (§11.7), and the reason and backoffs of earlier
failed direct tries are cleared. Under §11.7 a pending confirmation that does not move P at that
evaluation is discarded. So a relayed peer moves to the first address confirmed, and to a
better-ranked one if that answers after the move. WireGuard keeps its session; the peer roams
when it sees packets from the new path (§11.5).

Until v0.5.15 the endpoint that last answered stayed the relay until a packet of the session
had been answered directly, so a punch confirmed while nothing was being said was undone at the
next look and a peer with little to say stayed on its relay through every round of probes.

---

## 11. Client path selection

### 11.1 Inputs

From each network map (`client/daemon/apply.go:286-495`):

- per peer, **direct candidates**: `peer.endpoints` in map order, with invalid, zoned,
  port-0, unspecified, multicast, loopback and link-local addresses and addresses inside the
  mesh's ranges dropped — also addresses in the relay path prefix
  `fd73:7562:7370::/48`, `0.0.0.0/8` and `255.255.255.255` — IPv4-mapped addresses unmapped and
  duplicates removed (`client/daemon/daemon.go:847-879`; the path selector drops relay path
  addresses again, `client/relaynet/paths.go:435-445`). Peers left out because they share a mesh
  address (`05` §5.1) get no candidates and no relay path. The list is then *arranged* for
  where this node is, before it is cut (§11.7): the first **4** are walked and the first **8**
  are probed (`client/relaynet/paths.go:410-433,449-543`);
- `NetMap.relays`, `NetMap.tickets` and `NetMap.relay_tickets` (§5.7), given to the relay
  manager only if the map is not quarantined and its lease has not expired; otherwise the manager
  is given no relays (all relay connections close) (`client/daemon/apply.go:252,482-487`);
- per peer, its tranche name (for §5.7), whether it speaks Punch2 (§10.1: by `caps` when the
  map has them, else by version) and (v0.5.16) whether it is sent punch calls (§10.2: by
  `client_version` alone) (`client/daemon/apply.go:415-420`);
- this node's own public addresses (the coordinator's `self.public_addr` and, on the userspace
  datapath, the mappings relays saw) and interface subnets (`client/daemon/apply.go:294-308`),
  which order a peer's candidates (§11.7) and (v0.5.16) rank the addresses that answer probes
  (§10.4);
- (v0.5.16) the mesh's ranges as the map gives them and the client accepts them (`05`), kept for
  the filter applied to the addresses of a peer's punch call (§10.2 step 6;
  `client/daemon/apply.go:263-264`, `client/daemon/wiring.go:43-45,357-367`);
- the current peer set (`Paths.Has`), used to filter deliveries and punch probes, and the map's
  `revoked_serials`, used to refuse relay certificates (§5.1).

### 11.2 Relay manager lifecycle

- `UpdateTickets(relays, tickets, relay_tickets)` (`client/relaynet/relaynet.go:237-290`): a relay that
  disappeared, whose **name, identity or endpoints** changed, or for which the map has no bundle
  (§5.7) is stopped (its connection closed). A change of `priority` or `serves` alone only
  updates what steers the choice of relay.
- **New tickets.** If only the bundle differs from the previous map's, a running relay is
  **not** restarted; new tickets are registered **over a second connection while the first keeps
  serving** (test `TestNewTicketsKeepRelayUsable`). Every map carries freshly signed tickets
  (`issued` = map build time), so the client does not register every one
  (`client/relaynet/relaynet.go:314-371,432-443,710-740`; tests
  `TestRegistrationKeptForSameTickets`, `TestMapsDuringRegistration`): the current registration is **kept** while
  the new bundle *says the same* as the registered one (same `src_node`, `src_key`, `relay` and
  set of 32-byte `dsts`) and less than half of the registered bundle's life
  (`issued + (expires − issued)/2`) has passed. The newest bundle is then registered when that
  half-time comes, or 30 s before `RelayRegistered.expires`, whichever is first. A bundle that
  says something different is registered at once. Relays MUST tolerate re-registration and a
  node briefly holding two connections; the newest-wins rule (§5.5) drops the older one.
- `Reregister()` (`client/relaynet/relaynet.go:404-416`): makes every running relay register
  again the same way (second connection first), whatever its tickets. The client calls it after
  every successful node-certificate renewal (03 §7.1; `client/daemon/sync.go:537`), so a
  registration made with a certificate the coordinator just retired (rename — since v0.5.15
  also one the node's owner asks for from the node itself, `03` — or identity change) is
  replaced before the relay drops it, and when the network changed, the machine woke, or an exit
  node's routes were put in or taken out (`client/daemon/netwatch.go:152-169`, `client/daemon/exit.go:246-251,272-275`):
  connections made before then would lead nowhere on the new path (§11.9).
- Per relay (`client/relaynet/relaynet.go:446-807`):
  1. Requires a `tls` endpoint (the first one listed); a relay without one is never used.
  2. Resolves the TLS host (IP literal or DNS name; up to 4 addresses tried, §5.1) and, if
     present, the first `udp` endpoint's host; the UDP address is chosen as in §6.2.
  3. TLS-dials with the node certificate, `ServerName = relay.identity`, TLS 1.3, pinned root,
     revocation check (§5.1), TCP keep-alive as in §2, socket pinned while an exit node is in use
     (§11.9).
  4. Registers (§5.2), installs session/key (counter 0, fresh replay window, zero bind nonce,
     capabilities from the reply), sends one beat at once (§6: BindCheck, or Bind + Echo).
  5. Reads stream frames (Deliver, Status) until the connection ends; a writer goroutine sends
     queued stream frames (§11.3). When a registration is due (above), it registers again on a
     **new** connection; on success it installs the new session, closes the old connection and
     sends a beat for the new session; on failure it keeps the current registration and tries
     again after 5 s, doubling to 60 s.
  6. When the connection fails or closes: wait the backoff and repeat with the relay object's
     **current** tickets. The backoff is 2 s, doubling to 60 s across consecutive attempts; new
     tickets or `Reregister` cut a wait short. The backoff returns to 2 s only after a
     registration that **lasted at least 1 minute**, so a relay that accepts and hangs up cannot
     have the node back every 2 s (upstream finding #84; test `TestRelayCantForceReregistration`),
     and a registration is not renewed for its expiry sooner than 1 minute after it was made,
     whatever `RelayRegistered.expires` says.
- Every 20 s for every relay: one beat (§6.2, §6.5).

### 11.3 Sending through a relay (`client/relaynet/relaynet.go:1217-1263`)

- UDP is used when `now − udpOK < 60 s` (an EchoReply or BindAck arrived within the last 60 s),
  the UDP address is valid, and the relay is registered: send the UDP-form Data (session, next
  counter, MAC) to the relay's UDP address, from the shared socket (§11.6).
- Otherwise, if the TLS connection is up: the stream-form Data, length-prefixed, is put on that
  connection's send queue (256 frames) and written by its writer goroutine with a 5 s deadline
  per frame. If the queue is full the frame is dropped (`relay send queue full`).
- Otherwise: the send fails (`relay unavailable`) and the datagram is dropped.

Sending never blocks the datapath (upstream findings #34, #35; `client/relaynet/relaynet.go:639-708`;
test `TestStalledRelayNeverBlocksSend`): a relay that stops reading its stream must not stall a
node's traffic. A write that fails or times out drops the
registration at once (the relay is not `Usable` until it has registered again); after a
**timeout** the relay is also ranked after all others for 1 min, doubling up to 15 min with each
further timeout (an hour without one starts over).

### 11.4 Relay choice (`client/relaynet/relaynet.go:1267-1323`, `client/relaynet/paths.go:259-268,1048-1120`)

`Usable(dst)` lists relays that are registered, not exhausted (`now > exhaustedUntil`), not
marked unreachable for `dst` (`now > unreachable[dst]`), and that serve `dst` and were given it
in their tickets (§5.7); sorted by: not stalled (§11.3) before stalled, then `priority`
ascending, then measured RTT ascending (no RTT yet = 1 h), then name. A UDP path is not required
for a relay to be usable.

The relay for a packet is evaluated **per packet** (WireGuard datagrams and PQ messages alike):
the first of `Usable(dst)` that is not *passed over* for that peer, or `Usable(dst)[0]` when all
are.

**Passing a relay over (**`client/relaynet/paths.go:28-33,670-745`; test
`TestRelayPassedOverAfterSilentRounds`**).** While a peer is relayed, the client watches what it
sends to the peer through the relay it uses and what comes back *through that relay* (a Deliver
from the peer, or a believed NotRegistered/Denied about it). A *round* is
15 s that begin when frames go out with nothing heard since; it counts as silent if frames went
out through at least half of it and nothing was heard. After **3** silent rounds in a row the
relay is passed over for that peer for 10 min, doubling with each repetition up to 1 h, and the
next usable relay carries the peer. Rounds in a row start over when something is heard, when
sending pauses for more than 30 s, or when another relay is chosen; once every
usable relay is passed over the marks are cleared. An offline peer does not trigger this: the relay answers
NotRegistered, which is an answer.

**What counts as heard (changed in v0.5.17,** `client/relaynet/paths.go:683-745`,
`client/relaynet/relaynet.go:1172-1192`; test `TestRelayPassedOverAfterSilentRounds`, extended for it**).** Only
what the **datapath authenticated** from the peer — a completed WireGuard handshake, a received
message (last-receive time), or receive counters that grew since the last look where the datapath
gives no times — or the relay's own **answer** about the peer (a believed NotRegistered/Denied,
while the relay manager holds it). A Deliver from the relay is no longer heard by itself: up to
v0.5.16 any Deliver "from" the peer started the rounds over, so a relay that dropped the peer's
frames kept itself chosen by delivering one frame of junk per round. A client SHOULD likewise
count only authenticated traffic, or the relay's word that the peer is not there, as an answer
from a relay.

### 11.5 Per-peer state machine without traffic counters (`client/relaynet/paths.go:563-668`)

Modes: `direct`, `punched`, `relay` (and `none` for display). `Evaluate` reads each peer's
current WireGuard endpoint, last-handshake time and byte counters from the datapath.

Once the datapath has reported a non-zero byte counter (or last-receive / last-send time) for any
peer, paths are judged by traffic (§11.7) for the rest of the session. The daemon always passes
the counters (`client/daemon/paths.go:188-190`), so the rules of this section apply only until the
first byte has moved, and to a caller that passes none:

- `live` = a handshake within the last 150 s;
- `onRelay` = the endpoint is the peer's relay endpoint (virtual address on userspace, loopback
  forwarder socket on kernel; §11.6);
- `since` = when the mode was last set (initialized on first evaluation).

First matching rule wins:

| # | Condition | Action |
|---|---|---|
| 1 | live ∧ onRelay ∧ a punch-confirmed address exists | set endpoint = confirmed address, mode `punched`, clear confirmation (WireGuard keeps its session; the peer roams to us); v0.5.16: the address and its rank are also remembered as the endpoint that last answered (§10.4) |
| 2 | live ∧ onRelay | mode `relay` (no change) |
| 3 | live (direct) | mode stays `punched` if it was, else `direct`; remember endpoint |
| 4 | mode ∈ {direct, punched} ∧ not live | if `now − since < 5 s`: wait. Else if another candidate remains: advance to the next candidate (mode `direct`). Else: wrap to candidate 0, record reason "no handshake on any direct address", and if `Usable(peer)` is non-empty set the relay endpoint (mode `relay`), else set candidate 0 again (mode `direct`) |
| 5 | mode = relay ∧ not live | if `now − since < 15 s`: wait. Else, if the peer has candidates, go back to candidate 0 (mode `direct`); otherwise just reset `since` |

Endpoint changes are pushed to the datapath (`SetEndpoint`) only when the endpoint actually
changes. Initial endpoint when a peer is first configured: the last endpoint set, else candidate
0, else the relay endpoint (`client/relaynet/paths.go:545-561`).

**When `Evaluate` runs (informative;** `client/daemon/paths.go:16-56,193-287`**).** Every 1 s while
data passes and for 15 s after; 3.05 s after a handshake
was begun on the userspace datapath; every 1 s for 3 s after a round of punch probes and while a
peer rests on a direct address on trial (§11.8); at once when a map was applied, the network
changed or the machine woke, and (v0.5.16) when a punch probe's answer was taken as a
confirmation (§10.4; `client/relaynet/paths.go:363-371,1262-1267`, `client/daemon/wiring.go:312`);
otherwise every 30 s (userspace) or 5 s (kernel datapath), and not
at all while there are no peers. The same look sends the punch rounds and calls that are due
(§10.1, §10.2).

**Keeping a punched endpoint (**`client/relaynet/paths.go:1145-1168`): for
**15 s** after a peer was switched to `punched`, WireGuard datagrams that still arrive from that
peer through a relay are injected into the userspace datapath as coming from the punched direct
address instead of the peer's virtual address. Otherwise WireGuard, which roams to the source of
every authenticated packet, would roam back to the relay before the peer had seen our direct
packets, and the switch would never stick. After 15 s relayed packets again appear from the
virtual address, so a broken direct path heals by roaming back to the relay. This is local
behaviour; it needs nothing from the peer or the relay.

**A relabelled address belongs to one peer (upstream finding #57;**
`client/relaynet/paths.go:1170-1234`, `client/daemon/wiring.go:60-83`; test `TestPunchHeld`**).** While relayed
datagrams of peer P are given a direct address A as their source (above, and for 15 s after the
last such datagram), the userspace WireGuard device treats A like a virtual address: a datagram
with source A is accepted for P only. A client that relabels relayed datagrams this way MUST
apply the same rule, and MUST accept a datagram from a virtual address only for the peer that
address stands for; otherwise a relay could move one peer's endpoint to another peer's address
by delivering under a chosen `src`. (The device side is in `05-datapath.md`.)

Note: docs/relay.md describes "re-check the lowest-priority relay every 60 s"; the client has no
such timer — relay choice is re-evaluated per packet (§11.4) and status-driven exclusions last 5 s or
until `resume_at` (at most 25 h).

### 11.6 Datapath integration

**Userspace datapath** (`client/relaynet/magicsock.go`): one UDP socket (the WireGuard port) carries WireGuard,
relayproto frames and punch probes. Inbound datagrams starting with the magic are handled as
control (Punch/Punch2 → PunchAck; PunchAck → confirmation; everything else → relay manager);
others go to WireGuard (`client/relaynet/magicsock.go:238-346`). A relayed peer's WireGuard endpoint is a
**virtual address** in `fd73:7562:7370::/48` (ULA, never routed): bytes 12..15 hold a per-peer
counter (from 1, stable for the daemon session), port `1` for WireGuard and `2` for PQ
(`client/relaynet/paths.go:77-86,277-306`). WireGuard writes to a virtual address become `Data(channel 1)` via
the relay of §11.4 (`client/relaynet/magicsock.go:700-730`); Deliver(channel 1) from a current peer is injected
into WireGuard as if received from the source peer's virtual address (or its punched address,
§11.5), so WireGuard roaming moves peers between paths without new handshakes. The exception
(v0.5.16): a channel-1 payload that is a relayproto frame (`IsFrame`) is never injected; a
PunchCall is acted on (§10.2) and any other type is dropped
(`client/relaynet/magicsock.go:477-495`). A PunchCall that arrives as a UDP datagram of its own
(not inside a Deliver) falls under "everything else" above and is ignored. A read of the
socket that fails is retried with a pause doubling from 10 ms to 1 s, and after 8
failures in a row the session is rebuilt (`client/relaynet/magicsock.go:167-236`); informative.

**Kernel datapath** (`client/relaynet/forwarder.go`): the kernel owns the WireGuard socket, so:
- the relay manager uses its **own** ephemeral UDP socket (all addresses, OS-chosen port) for
  Echo, Bind/BindCheck, UDP Data and receiving Deliver/Status/BindAck (`client/relaynet/relaynet.go:188-214`;
  tracked by `client/bypass` so that it is pinned while an exit node is in use, §11.9);
- for each relayed peer the forwarder opens a UDP socket on `127.0.0.1:<ephemeral>` and that
  becomes the peer's kernel WireGuard endpoint. Datagrams arriving there **from
  `127.0.0.1:<wg port>` only** are sent as `Data(channel 1)` to the peer via the relay of §11.4;
  other sources are ignored. Deliver(channel 1) from the peer is written from that same socket to
  `127.0.0.1:<wg port>`, so the kernel sees a consistent endpoint and roams to a direct address by
  itself when the peer appears there. Sockets are opened only for current peers and
  closed for peers no longer in the map (`client/relaynet/forwarder.go:151-245`).
  (v0.5.16) A channel-1 payload that is a relayproto frame — a punch call — is dropped before
  it reaches the forwarder (`client/daemon/wiring.go:339-341`; §10.2).
  A Deliver is written to the kernel only if it is the named peer's: an
  initiation must decrypt to that peer's static key (at most 10, then 5 a second, per peer), and
  a response, cookie reply or transport message must carry a receiver index the kernel sent to
  that peer through the forwarder (`05` §4.2; `client/relaynet/forwarder.go:84-148,204-215`). A
  session made directly that moves to a relay passes again after the next handshake through the
  relay.
- No punching and no Mapped/NAT reporting on this datapath.

**PQ messages** (both datapaths, `client/daemon/apply.go:139-158,437-439`,
`client/daemon/wiring.go:350-354,413-424`): each peer's PQ endpoint list holds its virtual PQ address
(`…:2`) **last**, after the peer's direct candidates at its PQ port (see `06-suite-and-keyx.md`
§7.8 for how the exchange uses relay paths); PQ frames addressed there are sent as
`Data(channel 2)` via the relay of §11.4, and Deliver(channel 2) is injected into the PQ exchange
as coming from the source's virtual PQ address. PQ framing is in `06-suite-and-keyx.md` §6.

Under sx1 the keyx messages are large (`06` §3), so channel 2 carries frames close to the
relayproto limits. An "SQ" frame is a 9-byte header plus a fragment (`client/pq/frag.go:15-30`);
a message is cut into fragments of 1100 bytes, or of 1200 toward a peer with the
`pq-large-fragments` cap (every peer on the live network, §10.1):

| keyx message (06) | bytes | "SQ" frames, 1100-byte cut | "SQ" frames, 1200-byte cut |
|---|---|---|---|
| Init in InitAuth (type 7) | 3486 | 1109, 1109, 1109, 195 | 1209, 1209, 1095 |
| Resp | 3445 | 1109, 1109, 1109, 154 | 1209, 1209, 1054 |
| Resp2 (round-9: a Resp followed by a 32-byte response tag, `06`) | 3477 | 1109, 1109, 1109, 186 | 1209, 1209, 1086 |
| Conf, Ack | 43 | 52 | 52 |

(Round-9 also added Init2, an Init of another type and the same size, answered only by a Resp2;
which form a pair uses follows the `pq-resp-tag` peer cap, `06`. `client/pq/frag.go:409-425`,
`core/keyx/keyx.go:63-70,113-116`.)

Each "SQ" frame is one relayproto payload (≤ 1500, §3.7), so through a relay the largest frame
is a UDP Data of 77 + 1209 = **1286** bytes (1334 with IPv6 and UDP headers) or a UDP Deliver of
61 + 1209 = **1270**; on the TLS stream 2 + 37 + 1209 = 1248. All are under the relay's 2048-byte
receive buffer and the 4096-byte stream limit. A relay MUST NOT assume channel-2 payloads are
small, and the per-node rate and daily cap count them like any other payload.

**Deliveries from non-peers** (both datapaths): the relay manager drops every Deliver whose `src`
is not a current peer before handing it to the datapath (`client/relaynet/relaynet.go:1046`, `IsPeer` =
`client/daemon/wiring.go:285`), so a misbehaving relay cannot make a node allocate virtual
addresses, sockets or goroutines for arbitrary keys.

### 11.7 Path selection by traffic

Upstream findings P3, W6. Local behaviour: nothing here is visible on the wire except which
address handshakes and data go to, and when. It is specified because it decides how soon a
client leaves a broken path, and so how a relay or peer experiences it. Source:
`client/relaynet/paths.go:35-60,98-120,747-998`; tests in `client/relaynet/paths_traffic_test.go`.

Inputs per peer: the datapath's endpoint, last handshake and byte counters; what the userspace
socket saw go to the endpoint (handshake messages included); WireGuard datagrams handed to a
relay. A *send* is any of these growing; an *answer* is a completed handshake or received bytes.

**Addresses shared by peers (v0.5.17,** `client/relaynet/paths.go:569-605,887-920,1005-1045`,
`core/wireguard/handshake.go:488-508`; test `TestSharedAddressSendsCountPerPeer`**).** Several
nodes behind one NAT are each given its public address as a candidate, so two peers' endpoints
can be the same address and port. Where the socket's sends are counted, a send to such an
address used to count for every peer there: one peer's handshake initiations, unanswered by the
other, counted as unanswered sends to an idle peer and moved it off a direct path that worked.
At every evaluation the client now notes the direct addresses that more than one peer is at
(its chosen endpoint or the datapath's). A send to one of those counts for a peer only if it is a
**handshake initiation made for that peer**: 148 bytes, type 1, with a `mac1` that is right for
that peer's public key (`MAC1Key = HASH("mac1----" ‖ peer's public key)`, the key WireGuard
itself uses for `mac1`; only the intended peer's key makes it match). Every other datagram to a
shared address (transport data, responses, cookies) still counts for no single peer there
apart from what the datapath counters say. Sends to an address only one peer is at count as
before. Such per-peer initiation records are kept for one minute. Local behaviour; a client
SHOULD avoid letting one peer's sends judge another's path.

- **Idle is not broken.** A peer nothing was sent to for 12 s is idle. Its endpoint is put to
  rest where the next attempt should start: the endpoint that last answered, else the best
  candidate, else the relay endpoint.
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
- **Candidate order** (`client/relaynet/paths.go:449-543`; tests `TestCandidateOrder`,
  `TestArrangePutsPointToPointFirst`), applied when the node
  knows its own place (§11.1): loopback, link-local, unspecified and multicast addresses are
  dropped; private addresses (RFC 1918, ULA, 100.64.0.0/10) are kept only if on a subnet of this
  node or if the peer is behind the same NAT (one of its candidates is an address others see
  this node at), and then go **first** (those on this node's subnets before others) — except a
  private address on this node's subnet when the node knows its public address and the peer does
  not share it, which goes **last**; public addresses stay in map order, IPv6 ones only if this
  node has a global IPv6 address or is on that subnet. **v0.5.16:** among the addresses that go
  first, one on a **point-to-point subnet** of this node (IPv4 /30 or /31, IPv6 /126 or /127)
  comes before one on another subnet of this node, which comes before one on no subnet of this
  node (the same-NAT case); within each of the three the map's order is kept (a stable sort). A
  peer lists the address of its default route first, which is the LAN's, so a cable between two
  machines on one LAN was never tried before. The walk takes the first 4, but if that
  leaves an address family out entirely, the fourth place goes to the best address of that
  family. Probes go to the first 8.
- A confirmed punch (§10) moves a relayed peer to the confirmed address at the next evaluation,
  as in §11.5 rule 1. **v0.5.16:** the evaluation follows the confirmation at once; a peer
  already in mode `punched` moves again if a better-ranked address is confirmed; and the
  confirmed address becomes the endpoint that last answered, so that an idle peer's endpoint
  rests there and not on the relay (the exact rules are §10.4). A confirmation that is pending
  while the peer is neither relayed nor punched, and the datapath's endpoint is not the relay
  endpoint, is discarded.

### 11.8 Leaving a relay without a punch

A peer on the kernel datapath cannot answer probes, so a pair with such a node would otherwise
stay on a relay for good once it was there. Source: `client/relaynet/paths.go:928-975,1055-1120`,
`client/relaynet/magicsock.go:700-730`; tests `TestRelayedDatagramsAlsoGoDirect`,
`TestRelayedPeerTriesDirectWhenIdle`.

- **Node with the userspace socket:** while a relayed peer's WireGuard datagrams flow, and UDP
  works toward at least one relay, every such datagram is **also** sent to one direct candidate
  for 1 s, then not again for 30 s, 1 min, 2 min, 5 min (5 min from then on); each try takes the
  next walked candidate in turn. (v0.5.17) The schedule starts over when the peer leaves relay
  mode, as the rounds of §10.1 do; before, a peer that came back to a relay kept the long wait (test `TestLeavingRelayResetsCopies`). The copy is the same WireGuard datagram, byte for byte. If the
  direct copy arrives first, the peer's WireGuard accepts it, roams to its source and answers
  there (the relayed copy is then rejected by WireGuard's replay window); this node roams when
  that answer arrives. If no copy arrives, nothing changes. A receiver needs nothing beyond
  standard WireGuard roaming and replay protection. PQ messages are never copied this way.
- **Node on the kernel datapath:** when a peer whose good endpoint is the relay is idle, its
  endpoint is parked on its best direct candidate (a *trial*) on the same schedule of waits, if
  UDP works toward a relay; the next packets try the direct path and go back to the relay if
  nothing answers within one handshake message's 3 s.

### 11.9 Exit nodes: relay paths stay off the tunnel (v0.6.0-next)

When the user has chosen an exit node and the map offers it (`05` §12, `12`), the client routes
`0.0.0.0/1` and `128.0.0.0/1` into the mesh interface. Round-9: with a **held** choice, which is
the default, the routes are also in while the map does not offer the exit — from the start of
the session, before the first map — and internet traffic waits in the tunnel instead of leaving
directly (`05`). Without more, the daemon's own traffic to
relays — and so every relayed path, including the one to the exit itself — would be routed into
the tunnel it carries. So, while the exit routes are in, the client pins its sockets to the
physical interface (`client/bypass/bypass.go:3-9,48-96`, `client/daemon/exit.go:55-108,176-279`).
The sockets are pinned before the routes go in and unpinned after they are out; if a route
cannot be removed, they stay pinned.

- **Long-lived UDP sockets**, tracked for as long as they are open (`bypass.Track`): the
  userspace datapath's WireGuard socket, which also carries relayproto UDP and punch probes
  (`client/datapath/userspace.go:115-118`); the relay manager's own socket on the kernel datapath
  (`client/relaynet/relaynet.go:193,227`); the PQ socket (`client/pq/pq.go:337`).
- **Sockets dialled while pinning is on** (`bypass.Control`): every TLS connection to a relay
  (`client/relaynet/relaynet.go:516`) and the connections to the master.
- **How:** macOS sets `IP_BOUND_IF` and `IPV6_BOUND_IF` to the index of the interface of the
  IPv4 default route, skipping `utun*`, `lo*` and the mesh interface
  (`client/bypass/bypass_darwin.go:16-28,36-74`); Linux sets `SO_BINDTODEVICE` to the interface of
  the IPv4 default route with the lowest metric other than the mesh interface
  (`client/bypass/bypass_linux.go:17-82`). Turning it off unbinds (index 0 / empty device name).
- **Names (round-9).** While pinning is on, the names the daemon itself looks up — the hosts of
  a relay's `tls` and `udp` endpoints (§5.1, §6.2), the master's — are not left to the machine's
  resolver, which may lead into the tunnel or ask only resolvers behind the exit. The client
  asks up to **8** resolvers in turn (the system's own, then the map's; `05`), each over pinned
  UDP sockets with one A and one AAAA question, 3 s per resolver, and takes the answer of the
  first resolver that gives any address, IPv4 addresses before IPv6; only if none answers does
  it ask the machine's resolver. A resolver on a loopback address is asked over an unpinned
  socket; an IP literal is never looked up. With pinning off, the machine's resolver is asked
  as before (`client/bypass/lookup.go:17-135`, `client/relaynet/relaynet.go:180-185`,
  `client/daemon/exit.go:368-385`). The 10 s dial deadline of §5.1 still covers the lookup.
- **Changes.** Connections already open when the exit routes go in or out are not moved: the
  client re-registers with every relay (second connection first, §11.2) and makes its control
  client anew at once (`client/daemon/exit.go:246-251,272-275`, `client/daemon/netwatch.go:152-169`).
  Under a held choice the exit peer's coming and going in the map changes neither the routes
  nor the pinning, so nothing is registered again for it. When
  the default route moves to another interface (a network change), the tracked sockets are
  pinned to the new one before the relays are registered again (`client/daemon/exit.go:387-405`).
- Using an exit node needs the userspace datapath (`client/daemon/exit.go:20-37,184-190`); a
  kernel-datapath client uses none and pins nothing.

A client that routes internet traffic into the mesh MUST keep its relay connections (TLS and
UDP), its WireGuard socket and its PQ socket off the tunnel by some such means. Relays see no
difference: a pinned client's frames are the same frames.

---

## 12. Normative requirements summary

### 12.1 Relay MUST

1. Listen on UDP and TCP; require TLS 1.3 with a verified client certificate chaining to the
   pinned mesh root, present its relay identity chain, and extract the node identity with the
   `ParseIdentity` rules (§5.1).
2. Read exactly one registration (≤ 65535 bytes, stream-framed JSON) after the handshake, validate
   it in the order of §5.3 (including the revoked-serial, `relay` and `serves` checks, the
   previous ticket keys and the newest-bundle check), and answer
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
    tranche it no longer serves, or whose bundle's ticket key is no longer accepted.
11. Forward payload and channel unmodified; accept only channels 1 and 2 and payloads ≤ 1500 bytes;
    reject stream frames of length 0 or > 4096 after registration by closing the connection.
12. Ignore non-Data frames on the stream and unknown/malformed/unauthenticated UDP frames without
    replying.
13. Write the registration reply before any other frame on the stream (§5.4), and send every UDP
    EchoReply, Deliver, Status and BindAck from the address and port of its advertised `udp`
    endpoint (§7).
14. List in `RelayRegistered.caps` only capabilities the request listed and that it applies to
    the session; serve a session that lists none without `bind-check` (§5.6), unless configured
    to require it (§6.5).
15. Refuse a bundle older than the newest one registered for
    the same key (§5.3 check 9) and answer Denied when the destination's newer bundle omits the
    sender (§8.2); charge UDP frames that name a live session to that session before the source
    address, so frames forged from a node's address can't starve it (§8.4).
16. (v0.5.16) Forward a channel-1 payload that begins with the relayproto magic — a punch call,
    §3.15 — exactly like any other channel-1 payload: same decision order, limits and accounting,
    no inspection, no change. (A relay that follows items 7 and 11 already does; nothing is
    negotiated and no relay of any version needs a change.)
17. (round-9; a SHOULD) Unless its operator says otherwise, refuse a ticket bundle that
    names no relay (§5.3 check 3b) and give a session without `bind-check` no UDP binding (§6.5).
    This is upstream's default now; before round-9 both were off unless asked for. Item 14's
    "unless configured to require it" describes that default.
18. (v0.5.18; a SHOULD) While a session's MAC failures are over their pace, go on checking the
    frames that come from the address the session is bound to, at a pace of their own, and
    charge only frames from elsewhere to their source address (§8.4).

### 12.2 Client MUST

1. Connect to every relay in a non-quarantined, unexpired map that has a `tls` endpoint and a
   ticket bundle, send the relay's identity as SNI, verify the relay certificate against the
   pinned root and `relay.identity`, refuse it if its serial is in the map's `revoked_serials`,
   and present its node certificate chain (TLS 1.3).
2. Send, verbatim, the relay's own bundle from `relay_tickets` when the map has one, else the
   map's `tickets`, as `RelayRegister` in the first stream frame (never more than 65535 bytes),
   and refuse to use a reply with an `error` or wrong-length `session`/`key`.
3. Re-register before `expires` (upstream: 30 s before) and when the map's tickets for that relay
   allow something else than the registered ones; it SHOULD do so on a new connection before
   closing the old one, and SHOULD NOT re-register for every new map whose tickets differ only
   in their times (upstream does both, §11.2). It MUST NOT register a bundle issued before one it
   has already registered at that relay: the relay refuses it (§5.3 check 9), and the
   relay's `Status(Denied)` for a pair whose newer bundle dropped the other is final for that
   bundle (§8.2). It MUST register with the per-relay bundle where the map has one: a relay with
   `RELAY_REFUSE_ANY_RELAY_TICKETS=true` (every live relay) refuses the any-relay one.
4. Ask for `bind-check` in every registration and keep its UDP binding alive at least every 60 s
   (upstream: 20 s) from the socket on which it wants deliveries: with BindCheck (§6.5) in a
   session whose reply listed `bind-check`, with Bind otherwise; with a counter that starts at 1 for each registration and grows by one per
   UDP frame of any type.
5. Use UDP Data only while the UDP path is confirmed (an EchoReply from the relay's address, or
   an authenticated BindAck, within 60 s), otherwise use the TLS stream; accept Deliver on both.
6. Accept a UDP Deliver, Status or BindAck only from a relay's UDP address, with a valid MAC
   under that relay's current session key and a counter its replay window accepts; accept an
   EchoReply only from the address the Echo went to; drop deliveries from keys that are not
   current peers.
7. Honour Status: LimitReached → stop using that relay until `resume_at` (upstream: at most 25 h);
   NotRegistered/Denied → avoid that relay for that destination for a while (upstream: 5 s), but
   only for a current peer it just sent to through that relay (§7); BadSession → re-register.
8. Choose relays by `priority` ascending first (upstream tie-breaks: RTT, then name), among those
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
13. While routing internet traffic to an exit node, keep relay TLS connections and the UDP
    sockets that carry relay, WireGuard and PQ traffic off the tunnel (§11.9), and register with
    every relay again when the exit is turned on or off. (Round-9) It SHOULD also keep the
    lookups of relay host names off the tunnel then (§11.9).
14. (v0.5.16) Never hand WireGuard a relayed channel-1 payload that begins with the relayproto
    magic (more than 4 bytes, `"SR" 0x02`): act on it if it is a PunchCall and the client
    implements §10.2, otherwise drop it, without error and without answer (§3.1).
15. (v0.5.16) If it reports a `client_version` that is a release ≥ `v0.5.16`, expect punch
    calls. A client that implements them MUST, on receipt: take a call only from a current peer
    and only if it opens under that peer's call key for the peer → self direction; check its
    time (within 2 minutes of its own clock, each value once per calling peer) and pace calls
    per calling peer before sending anything; probe only addresses it would accept as that
    peer's candidates from a map (never one inside the mesh's ranges, a relay path address,
    loopback, link-local, multicast, unspecified or port 0), with Punch2, at most 8 per call;
    and answer a call whose `CallAnswer` bit is clear with one call of its own that has the bit
    set, and never answer a call that has it set (§10.2).
16. (v0.5.16) When sending punch calls: send them only through a relay, as channel-1 Data to a
    peer the map shows on a release ≥ `v0.5.16` and that it is relayed with; seal each under its
    own call key (self → peer) with a nonce never used before under that key; list at most 8
    addresses, best first; give every call to a peer a `time` close to its clock that no
    earlier call to that peer carried (it SHOULD be strictly increasing; upstream draws it from
    the sequence its Punch2 probes to that peer use); and answer the peer's Punch2 probes as
    in item 10 (§3.15, §10.1, §10.2). It SHOULD send a call only once the relay has delivered
    something from the peer, and no more often than its probe rounds (the receiver acts on 3 in
    a row, then on one per 10 s).
17. (v0.5.18) List in a punch call to a peer whose map entry carries `call_mapped_only: true`
    only the mappings relays showed it, in unasked calls and in answers alike (§10.2).

---

## 13. Compatibility (informative but relevant to interop)

**Version names.** Upstream's tags run on from the old design into the redesign: `v0.5.14`
and everything before it is the old design (the last contract for it is v0.5.12), the redesign
landed on `main` after `v0.5.14` (the v0.6.0-next contract, upstream `fded081`, and `2b5e305`
after it, which a build reports as `v0.5.14-N-g…`), and **`v0.5.15` is its first tagged
release**, `v0.5.16` the second. "v0.5.x" below means **v0.5.14 and earlier**.

**v0.5.16 has no compatibility with v0.5.14 and earlier.** The relay protocol's existing frames
did not change (§16: the same bytes for every frame that existed), but nothing of v0.5.x gets as
far as speaking it with a v0.5.16 node or relay:

- A v0.5.x client cannot hold a v0.5.16 map: it pins an Ed25519 coordinator key and verifies
  maps with Ed25519 over `"subspace-netmap-v1\x00" ‖ payload`, while the master signs with sx1
  (`06` §2.5); the master's mesh TLS name is `master.<mesh_domain>`, not
  `hyperspace.<mesh_domain>` (`core/api/coordtls.go:33`). Without a map it has no tickets, no
  relays and no peers.
- A v0.5.x relay cannot sync with the master for the same TLS-name reason (`08`), so it never
  learns the master's ticket key; and its node certificate chains to the old network's root,
  which v0.5.16 clients do not trust (§5.1).
- Over channel 2 a v0.5.x client sends its ML-KEM-768 PQ messages (its own Init2 in InitAuth,
  Resp2, …), which are not keyx messages (types `0x11`–`0x16`, `06` §3; the keyx Init2 and Resp2
  of round-9 share only the names), and its static key is not a
  1701-byte sx1 KEM key (`06` §10).
- A v0.5.x state file has no `kem_key`; the v0.5.16 client resets it and enrolls again
  (`03`).

**Within the redesign** (v0.6.0-next / `fded081`, `2b5e305`, round-9 builds, v0.5.15, v0.5.16)
every node and relay speaks the same relay protocol, and as far as this chapter goes any mix
works (what else changed between them is in the other chapters):

| Pair | What happens |
|---|---|
| v0.5.16 node ↔ v0.5.16 node, both on the userspace datapath | punch calls both ways where the map gives each the other's release (§10.2); probing back and ranking at both ends (§10.3, §10.4) |
| v0.5.16 node ↔ node on v0.5.15 or older, or on a build whose version is not a release (`v0.5.14-N-g…`, `dev`) | no call is sent in either direction (the older node knows none; the v0.5.16 node sends none to a peer the map does not show on a release ≥ `v0.5.16`). The pair punches as in §10.1 and stays on the relay where that finds no path. The v0.5.16 node still probes back the address the other's probes come from and ranks the addresses that answer; the other needs nothing for that |
| v0.5.16 node ↔ v0.5.16 node on the kernel datapath | the kernel node sends no call and drops the ones it gets; as the row above, plus §11.8 |
| any node ↔ relay of any of these versions | the same frames. A v0.5.16 node's punch calls pass through an older relay unchanged (§12.1 item 16). A relay with round-9 defaults (§6.5) and a client that asks for `bind-check` and registers per-relay bundles, as every client of the redesign does, see no difference |
| relay with round-9 defaults ↔ a client that does not ask for `bind-check`, or registers the any-relay bundle | TLS-stream deliveries only; `tickets name no relay; update the client` (§5.3, §6.5). No such client exists in the redesign |

What is still negotiated, and still live, at `531a0a2`:

| Lever | Between | Where decided | Live setting |
|---|---|---|---|
| `bind-check` | node ↔ relay, per registration | `RelayRegister.caps` / `RelayRegistered.caps` (§5.6) | always agreed; relays also run with `RELAY_REQUIRE_BIND_CHECK=true` (§6.5), which since round-9 is the default |
| per-relay bundle (`tickets.relay`) | node ↔ relay | which bundle the node sends (§5.7) | relays run with `RELAY_REFUSE_ANY_RELAY_TICKETS=true` (since round-9 the default): only per-relay bundles register (§5.3 check 3b); the master still signs the any-relay `NetMap.tickets` too (`master/coord/netmap.go:92-119`) |
| `punch2` | node ↔ node | the map's per-peer `caps`, else `client_version` ≥ v0.5.8 (§10.1) | every peer has it (`-withhold-from-old-clients`) |
| `pq-large-fragments` | node ↔ node (channel 2 and direct) | same (`06` §6.1) | every peer has it |
| punch calls (v0.5.16) | node ↔ node, through a relay | the map's per-peer `client_version`: exactly `vX.Y.Z` and ≥ `v0.5.16` (§10.2). **No cap.** | sent to every relayed peer the map shows on such a release, by nodes on the userspace datapath; a node acts on any current peer's call |

A relay never learns a node's client version; to a relay a node only "listed `bind-check`" or
not. Two nodes never negotiate directly; the map decides. (A punch call is answered by a call,
but nothing is agreed by it: the answer is sent whatever the map says of the caller.)

**A third-party client** therefore MUST, to work on the live network: ask for `bind-check` and
implement BindCheck/BindAck (§6.5) or get no UDP deliveries; register with the bundle from
`relay_tickets` for each relay (a relay missing from `relay_tickets` is not used); implement
Punch2 both ways (§10.1); and accept the 1200-byte PQ cut (`06` §6.2). The `compact` capability
of docs/relay.md is not built (§14); a client MUST NOT expect it. Punch calls are optional: a
client without them works as a v0.5.15 client does (§10.2, "What an implementation without
punch calls loses"). If it reports a release ≥ `v0.5.16` as its version it will be sent calls,
and it MUST drop channel-1 payloads that begin with the relayproto magic instead of handing
them to WireGuard, whether or not it acts on them (§12.2 items 14–15).

---

## 14. Interop notes and docs/code differences (summary)

- **Interop note (security):** without `bind-check` a relay delivers to any address an
  authenticated Bind came from (§6.1); `RELAY_REQUIRE_BIND_CHECK` (on in the live deployment,
  and since round-9 on unless set to `false`) closes that (§6.5).
- **Interop note (round-9):** a relay started with no settings now refuses the any-relay bundle
  and gives sessions without `bind-check` no UDP binding; before, both needed turning on. A
  client written to the v0.6.0-next contract's MUSTs (ask for `bind-check`, register the
  per-relay bundle) is not affected.
- **Interop note (v0.5.16):** channel 1 is no longer WireGuard only. A relayed payload that
  begins with `"SR" 0x02` is a relayproto frame, today a PunchCall (§3.15); a client MUST NOT
  pass it to WireGuard. A relay does not look and does not change.
- **Interop note (v0.5.16):** punch calls go by the peer's **release string** in the map, not by
  a capability: a client that reports anything but `vX.Y.Z` ≥ `v0.5.16` is never called, and
  one that does is called whether or not it implements them (§10.2).
- **Interop note (v0.5.16):** the probes that follow a call are always Punch2, whatever the map
  says of the caller, and a call is acted on whatever mode the receiver holds the caller in. A
  node that sends calls MUST answer Punch2.
- **Interop note (v0.5.16):** a node now also probes the address a peer's probe came from
  (§10.3) and may move to a better address after it has moved once (§10.4); a peer sees a few
  more probes than before, each of which it answers or not under §10.1.
- **Interop note (security):** an old-form Punch names the sender's WireGuard key and is
  replayable; nodes use it only with peers the map does not show to speak Punch2 (§10.1), which
  on the live network is none.
- **Interop note:** a relay completes TLS only for a ClientHello naming it (§5.1).
- **Interop note:** the client reads the registration *reply* with a 4096-byte limit; a relay
  must keep the reply small (it is under 200 bytes).
- **Interop note:** the client sends Bind every 20 s and never Keepalive in sessions without
  `bind-check`; with it, BindCheck every 20 s and no Echo (§6.2, §6.5).
- **Interop note:** a client re-registers only when the tickets allow something else or are half
  spent (§11.2), and whenever the network changes or an exit node is turned on or off (§11.9). A
  relay must allow a node more than one connection (relays allow 4).
- **Interop note:** a LimitReached with `resume_at = 0` excludes the relay for no time (§7).
- **Interop note:** Echo is the only unauthenticated relay answer; it is padded (35 → ≤ 35 bytes)
  and rate limited, so it does not amplify. EchoReply is unauthenticated: a client takes it only
  from the relay's own address, and in a `bind-check` session not at all; in a session without
  `bind-check` an on-path attacker who can spoof the relay's address can still forge the mapping a
  client learns (and reports to the master; see `04` for what the master does with reported
  mappings).
- **Interop note:** channel-2 payloads are keyx "SQ" frames of up to 1209 bytes (§11.6); relayed
  frames are up to 1286 bytes of UDP payload.
- (v0.5.18) `docs/spec.md` §3f now says that a call to a gate host that may only answer lists
  the mappings alone ("`call_mapped_only` in the peer entry, set by the master") and that other
  peers that may only answer still get the interface addresses; that is §10.2. Neither document
  mentions the relay's separate pace for frames from a session's bound address (§8.4) or the
  batched stream writes (§3.11).
- docs/relay.md vs `531a0a2` (v0.5.18 changed two sentences of it, on when a relay asks the
  master again and on the renewed chain a relay refuses, both as 08 §4.6 has them; the rest is
  unchanged since `8b04653`; its "v0.5.8 additions", "v0.5.11 additions" and "v0.5.16 additions" sections agree with
  the code where this document cites them, and so do its stream frame limits, 65,535 bytes for the
  registration and `MaxStreamFrame` after it, §3.11, and its statement that both relay settings of
  §6.5 are on unless set to `false`; the differences below are in its other sections, except the
  first three):
  - "v0.5.16 additions" says a call is sent "once the relay has delivered something from that
    peer in the last 150 s"; the code also counts a NotRegistered/Denied the relay answered
    about that peer (§10.2);
  - it says "Flag bit 1: this call answers one"; the flag is the value `0x01`, the lowest bit
    (§3.15);
  - it says a relay "that doesn't know one drops it"; a relay never reads a call as a frame and
    forwards it (the same section says so further down: "The relay is not changed and doesn't
    look");
  - "Planned: compact Data/Deliver header" (capability `compact`, frame types `0x23`/`0x24`,
    a `PeerIndex` stream frame) is **not implemented**, as the doc itself says ("Not built yet"):
    `core/relayproto` has no such types and the relay grants only `bind-check` (§5.6). The
    contract follows the code;
  - usage flush every 5 s (doc: "fsynced at least every 10 s"; `relay/engine/engine.go:552-555`);
  - kernel-datapath echoes go from a separate ephemeral socket of the relay manager
    (`client/relaynet/relaynet.go:188-200`) and no Mapped/NAT is reported (doc: "from the WireGuard
    socket (userspace datapath) or the PQ socket (kernel datapath)");
  - no 60 s relay re-check timer (doc: "re-check the lowest-priority relay every 60 s"; §11.5);
  - per-node rate burst: the doc says "100 Mbit/s, 2 MB burst"; the code's bucket is
    `max(2 MB, rate/4)` = 3.125 MB at the default rate (`relay/engine/engine.go:296`);
  - "`Status(BadSession)` on the TLS stream only": the relay can also send it over UDP in the race
    of §7 (MAC'd, to an authenticated sender);
  - "keeps UDP Bind + Keepalive every 20 s per relay": the client sends Bind (or BindCheck) only;
  - "v0.2.1 nodes' unauthenticated probes (wire version SR1) are ignored": relayproto version 1
    is not spoken at all; a frame with another version byte is not a frame (§3);
  - the doc's order of a peer's endpoint candidates ("Master") is not the code's, and its
    observations confirm addresses rather than add them (04 §16);
  - the doc now describes the socket pinning of §11.9 ("While the node uses an exit node, its
    relay connections (TLS and UDP) are pinned to the physical interface with the default
    route") and names the userspace socket code as `client/relaynet/magicsock.go`, both as in
    the code. It says the relay's own code and output still call the master "the coordinator",
    which they do.

## 15. Open questions

- Ticket key rotation (`08`): a relay accepts bundles under the current key and the listed
  previous keys, and drops registrations under a key that leaves the list (§5.3). The client has
  nothing to do but register the bundles of its new map; a client whose registration was dropped
  reconnects with its backoff (§11.2), so a rotation with `--overlap 0` costs every node a relay
  reconnection.
- `RelayRegistered.expires` equals the ticket expiry; the client does not check it against its own
  clock beyond scheduling re-registration (a timer of at least 1 s, and no sooner than 1 min after
  registering).
- The relay→node counter is shared by Deliver, Status and BindAck; it is taken under the relay's
  lock but the datagram is written after the lock is released (`relay/engine/engine.go:1199-1210,1268-1271,
  1273-1279`), so concurrent UDP frames can leave slightly out of counter order; the 1024-frame
  window absorbs this. A from-scratch relay should keep counters strictly increasing per session.
- `PeerInfo.NoPunch` ("the peer cannot answer probes") exists in `client/relaynet/paths.go:134-152`
  but the daemon never sets it (`client/daemon/apply.go:415-417`), so kernel-datapath peers are still
  sent probes they cannot answer — and, since v0.5.16, punch calls they drop: the map does not
  say which datapath a peer runs.
- Punch calls are gated by the release string a peer reports, with no cap beside it (§10.2).
  A client whose versions are not upstream's `vX.Y.Z` numbering has no way to say "I take
  calls" other than reporting such a string; whether upstream will add a peer cap for it, as it
  did for Punch2 (v0.5.11), is not known.
- After a call, the called node's probes reach the caller as valid probes, which start the
  caller's rounds over (§10.1): where the caller's next round was more than 30 s away it is due
  at once, and carries another call. So two calls can follow each other within about a second;
  the receiver's pace (three in a row) takes them. This follows from the code as read
  (`client/relaynet/paths.go:1270-1291,1331-1379`); no upstream test shows the sequence.
- Whether a punch call counts as a frame sent to the peer for the silent rounds of §11.4
  (passing a relay over) was not traced. It does not count as a WireGuard send (§10.2).
- A relay grants `bind-check` and then keeps one pending `(address, nonce)` per session: two
  sockets of one node alternating BindChecks for the same session would never confirm. The
  client uses one socket per session.
- Exit nodes (§11.9): `bypass.Control` pins only sockets made while pinning is on, and the
  client relies on re-registering at once when the exit is turned on or off. A relay TLS
  connection that is being dialled at that moment may come up on the other path and stay there
  until its next re-registration; whether that can strand a registration was not tested.
- The PQ socket on the kernel datapath is pinned (§11.9), but a kernel-datapath client cannot use
  an exit node, so the pinning matters there only for an exit route the client did not set.

---

## 16. Test vectors

[`vectors/relayproto/`](vectors/relayproto/) builds every frame type independently and checks it
byte for byte against upstream `core/relayproto` (builders, `CheckMAC`, `SessionOf`,
`ParseDeliver`, `ParseStatus`, `ParseBindCheck`, `ParseBindAck`, `ParsePunch2`, `PunchTag`,
`PunchKey` from both sides, and since v0.5.16 `PunchCallKey`, `PunchCall`, `PunchCallTime`,
`ParsePunchCall`, `ParseData`); `go run .` with the `replace` in its `go.mod` pointing at an upstream
checkout at `531a0a2` (tag `v0.5.18`); full output in [`expected-output.txt`](vectors/relayproto/expected-output.txt).
Run against `531a0a2` (as against `3819414` and `8b04653`) the generator prints that file byte for byte and ends with
`ALL CROSS-CHECKS PASSED`. No frame that existed changed since the v0.5.10 contract: the 58
lines of that contract's output are all in the file, unchanged and in their order, and the 15
lines of the PunchCall vectors (v0.5.16) are inserted after the Punch2 vector.
(The vectors use only relayproto, X25519 and, for PunchCall, ChaCha20-Poly1305; nothing in them
touches the sx1 suite.)

The PunchCall vectors are built without upstream's AEAD: `aead.go` writes out ChaCha20-Poly1305
from RFC 8439 and checks itself against the example of RFC 8439 §2.8.2. Upstream's builder
draws its nonce at random, so a call cannot be compared with its output directly; instead (1)
the vectors below, built with fixed nonces, must open under upstream's `ParsePunchCall` with
the right time, flags and addresses, and must **not** open under the other direction's key; and
(2) for each of four calls (the three below and one with eight IPv6 addresses, 194 bytes) the
generator takes the nonce out of what upstream's `PunchCall` built, builds the call again
around that nonce, and requires the same bytes. Only (1) is printed.

Inputs: session id `000102…0f`; session MAC key `seq(0x20, 32)` = `2021…3f`; txid `a0a1…ab`;
WireGuard private keys `seq(0x10, 32)` (node I) and `seq(0x30, 32)` (node R), giving
`WG_I = d89e3bad…67ff66` and `WG_R = 34e42d4a…8e5847` (the same keys as `06` §9); payload
`040000 00dead`; observed address `198.51.100.7:41641` (IPv6 vectors: `[2001:db8::7]:41641`);
`resume_at` 2026-11-21T15:00:00Z; bind nonces `b0b1…b7` and `c0c1…c7`; Punch2 epoch 498687
(= 1795273200 / 3600) and time 1795273200123 ms. PunchCall (v0.5.16): the call from I has time
1795273200124 (the value after the Punch2's, as upstream's shared sequence would give), nonce
`d0d1…db`, flags 0 and the addresses `198.51.100.7:41641`, `[2001:db8::7]:41641`,
`203.0.113.64:29277`; the answer from R has time 1795273200200, nonce `e0e1…eb`, flags `0x01`
and the address `192.0.2.9:41820`; the call with no address has time 1795273200125 and nonce
`f0f1…fb`.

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
| `call_key(I → R)` = HMAC-SHA-256(`punch_key`, `"subspace-punch-call"` ‖ `WG_I`) | `9d6d218dfea5d7ef75e76f0349f9643db975c12fb7c98b788265c7b29c0fe335` |
| `call_key(R → I)` = HMAC-SHA-256(`punch_key`, `"subspace-punch-call"` ‖ `WG_R`) | `8f0ce63afd6a4d9be16840ef55a74e4a7f72a4e5b3989620ce035d7842448182` |
| PunchCall from I, 3 addresses (75): header, time, nonce, sealed (35), tag | `53520233` `000001a1fe9f11fc` `d0d1d2d3d4d5d6d7d8d9dadb` `dcf97a42475cd21760c7ae6e77a15e29d849bcc872f8694c781c7b4d59e1c5b031aff0` `6239916b8ab48f2219b1473a85ced1d8` |
| — its plaintext (35) | `00` `03` `04c6336407a2a9` `0620010db8000000000000000000000007a2a9` `04cb007140725d` |
| PunchCall from R in answer, 1 address (49) | `53520233` `000001a1fe9f1248` `e0e1e2e3e4e5e6e7e8e9eaeb` `ffe615bf1d7c6f78be` `cd816c3372b7f7cab307cc5ceb4842c0` |
| — its plaintext (9) | `01` `01` `04c0000209a35c` |
| PunchCall from I, no address (42) | `53520233` `000001a1fe9f11fd` `f0f1f2f3f4f5f6f7f8f9fafb` `faf4` `03e92ff05c1d9a17f4f83cdff9aff338` |
| Data UDP, counter 6, dst `WG_R`, channel 1, payload = the call from I (152) | `53520220000102030405060708090a0b0c0d0e0f0000000000000006` `34e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e5847` `01` *(the 75 bytes of the call)* `689bdb15fc13e78ab06e1c20be20666a` |
| Deliver UDP, counter 5, src `WG_I`, channel 1, the same payload (136) | `535202210000000000000005` `d89e3bad79437dbed9f843418304f460ff05c7fe81fe4a9577a804cb9367ff66` `01` *(the 75 bytes of the call)* `436cbffb4244d6572ac4a810aa2b0a3b` |

Replay window: after accepting 1, 5, 3, 2000 it accepts 977 and rejects 0, a second 1, and 976.
A fresh window accepts 2⁶⁴−2, then 2⁶⁴−1 (once), then 2⁶⁴−1024, and rejects 2⁶⁴−1025.
