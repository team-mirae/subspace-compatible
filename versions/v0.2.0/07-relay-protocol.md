<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 07 — Relay protocol (relayproto, node ↔ relay, node ↔ node punching, path selection)

Release: subspace **v0.2.0** (commit 48b692a). Copyright (c) 2026, Mirae Research.

This document is the wire contract between a **client** (`subspace` daemon) and a **relay**
(`relay serve`), and between two clients for hole punching. It also specifies the client's path
selection, since relay behaviour (freshness windows, status codes) only works with a client that
follows it. The coordinator side (relay tranche, enrollment, `POST /api/v1/relay/sync`, tickets
in the network map) is in `08-relay-coordinator.md`.

Sources (relative to the snapshot root): `core/relayproto/relayproto.go`, `core/api/api.go`,
`relay/engine/{engine,usage,sync}.go`, `relay/cmd/relay/main.go`, `client/relaynet/{relaynet,
paths,magicsock,forwarder}.go`, `client/daemon/daemon.go`, `server/coord/netmap.go`,
`server/ca/ca.go`. Tests with vectors: `core/relayproto/relayproto_test.go`,
`relay/engine/engine_test.go`, `client/relaynet/paths_test.go`.

---

## 1. Overview (informative)

- A relay is an enrolled node of the built-in `relay` tranche. It has a node identity certificate
  `<name>.relay.<mesh_domain>` and is **not** a mesh peer (no mesh IP, no WireGuard peers).
- Each client keeps one **mutually authenticated TLS connection** to every relay in its network
  map. The first message on that connection is a JSON **registration** carrying the client's
  coordinator-signed **ticket bundle**; the relay answers with a **session id** and a **session
  MAC key**.
- Data then flows either over **UDP** (frames MAC'd with the session key) or, when UDP does not
  work, over the same **TLS stream** (no session id, no MAC: TLS already authenticates).
- The relay forwards only **opaque** payloads on two channels: WireGuard datagrams (channel 1) and
  PQ PSK exchange messages (channel 2, framing in `06-pq-psk.md`). Both are authenticated end to
  end, so relay→node deliveries carry no MAC.
- The relay also answers unauthenticated **Echo** requests (STUN-like) so clients learn their
  public UDP mapping, and enforces a **daily egress cap**.
- Clients punch holes to each other with **Punch/PunchAck** frames sent directly between nodes
  (never via the relay).

All relayproto UDP datagrams and stream frames start with the 3-byte magic `"SR" 0x01`, which
cannot be confused with a WireGuard message (first byte 1..4) or a PQ exchange frame (`"SQ"`), so
all three share one UDP socket (`core/relayproto/relayproto.go:14-16`, test
`TestDistinctFromOtherProtocols`).

---

## 2. Constants

| Name | Value | Meaning | Source |
|---|---|---|---|
| `Magic` | `0x53 0x52 0x01` (`"SR"`, version 1) | starts every frame | `relayproto.go:29` |
| header length | 4 | magic (3) + type (1) | `relayproto.go:63` |
| `KeyLen` | 32 | WireGuard (X25519) public key | `relayproto.go:59` |
| `SessionLen` | 16 | session id | `relayproto.go:60` |
| `MACLen` | 16 | truncated HMAC-SHA-256 | `relayproto.go:61` |
| `TxIDLen` | 12 | echo/punch transaction id | `relayproto.go:62` |
| `MaxPayload` | 1500 | max forwarded payload bytes | `relayproto.go:66` |
| `MaxStreamFrame` | 4096 | max stream frame (after registration) | `relayproto.go:283` |
| `maxRegisterFrame` (relay) | 65535 | max registration message | `relay/engine/engine.go:47` |
| session MAC key length | 32 | random bytes | `engine.go:328`, `relaynet.go:304` |
| `BindFresh` (relay) | 60 s | a UDP binding is used this long after its last Bind/Keepalive | `engine.go:40` |
| `handshakeTimeout` (relay) | 10 s | TLS handshake + registration | `engine.go:42` |
| `streamQueue` (relay) | 512 frames | per-connection delivery backlog | `engine.go:50` |
| `writeTimeout` (relay) | 10 s | per stream write | `engine.go:51` |
| `maxConns` (relay) | 4096 | concurrent TLS connections | `engine.go:53` |
| relay maintenance tick | 5 s | sweep expired registrations + flush usage | `engine.go:276` |
| UDP receive buffer (relay) | 2048 bytes | longer datagrams are truncated (and then fail parsing or the MAC); the longest valid frame is 1569 | `engine.go:530` |
| `keepaliveEvery` (client) | 20 s | Bind + Echo to every relay | `relaynet.go:38` |
| `udpFresh` (client) | 60 s | UDP path usable this long after an EchoReply | `relaynet.go:39` |
| `dialTimeout` (client) | 10 s | resolve+dial+TLS; also registration deadline | `relaynet.go:40` |
| reconnect backoff (client) | 2 s doubling to `maxBackoff` 60 s | per relay object | `relaynet.go:41,234-249` |
| `unreachableFor` (client) | 30 s | after NotRegistered/Denied for a dst | `relaynet.go:42` |
| re-register lead (client) | 30 s | before `RelayRegistered.Expires` | `relaynet.go:323` |
| stream write deadline (client) | 5 s | per Data frame on TLS | `relaynet.go:508` |
| `handshakeLive` (client) | 150 s | a WG handshake this recent = path works | `paths.go:20` |
| `tryDirectFor` (client) | 5 s | per direct candidate | `paths.go:21` |
| `tryRelayFor` (client) | 15 s | on relay before retrying direct | `paths.go:22` |
| `maxDirectTries` (client) | 4 | candidates kept per peer | `paths.go:23` |
| path evaluation tick (client) | 1 s | `pathLoop` | `daemon.go:1118` |
| punch probe interval (client) | > 30 s since last round | userspace only | `daemon.go:1136` |
| probe/echo bookkeeping expiry | 30 s (probes), 20 s (echoes) | | `magicsock.go:145`, `relaynet.go:394` |

Default listen ports (relay): UDP `:41900`, TLS `:443` (`relay/cmd/relay/main.go:188-189`).

---

## 3. Frame formats

All multi-byte integers are **big-endian**. Offsets are from the start of the frame (the first
magic byte). In every table, bytes 0..3 are the common header:

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 1 | magic[0] | `0x53` (`'S'`) |
| 1 | 1 | magic[1] | `0x52` (`'R'`) |
| 2 | 1 | magic[2] (version) | `0x01` |
| 3 | 1 | type | see §3.1 |

`IsFrame(b)` is true iff `len(b) > 4` and bytes 0..2 equal the magic (`relayproto.go:72-74`); a
4-byte frame (header only) is **not** a frame.

### 3.1 Frame types

| Type | Name | Direction | Transport | Authenticated |
|---|---|---|---|---|
| `0x01` | Echo | node → relay | UDP | no |
| `0x02` | EchoReply | relay → node | UDP | no |
| `0x10` | Bind | node → relay | UDP | session MAC |
| `0x11` | Keepalive | node → relay | UDP | session MAC |
| `0x20` | Data | node → relay | UDP (with session+MAC) or TLS stream (without) | MAC on UDP; TLS on stream |
| `0x21` | Deliver | relay → node | UDP or TLS stream | none (payload is end-to-end authenticated) |
| `0x22` | Status | relay → node | UDP or TLS stream | none |
| `0x30` | Punch | node → node | UDP | no |
| `0x31` | PunchAck | node → node | UDP | no |

Channels (Data/Deliver): `0x01` = WireGuard datagram, `0x02` = PQ exchange message
(`relayproto.go:45-48`). Any other channel value makes a Data frame malformed.

Status codes (`relayproto.go:51-56`): `1` LimitReached, `2` NotRegistered, `3` Denied,
`4` BadSession (semantics in §7).

### 3.2 Address encoding (`AddrPort`)

Used in EchoReply and PunchAck (`relayproto.go:293-329`):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | family: `4` or `6` |
| 1 | 4 or 16 | address bytes |
| 5 or 17 | 2 | port (uint16 BE) |

Total 7 bytes (IPv4) or 19 bytes (IPv6). The writer MUST unmap IPv4-mapped IPv6 addresses
(`::ffff:a.b.c.d`) and encode them as family 4. Any family byte other than 4/6, or a short
buffer, is malformed. Trailing bytes after the address are ignored by the parser.

### 3.3 MAC

`MAC(key, msg) = HMAC-SHA-256(key, msg)[0:16]` (`relayproto.go:118-122`). For a sealed frame,
`msg` is **every byte before the MAC**, including magic and type. The MAC is appended as the last
16 bytes. Verification MUST be constant-time (`hmac.Equal`, `relayproto.go:167-173`). `key` is
the 32-byte session MAC key from `RelayRegistered.key`.

### 3.4 Echo (`0x01`) — exactly 16 bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 12 | txid (random) |

A relay MUST reject (ignore) an Echo whose length is not exactly 16 (`relayproto.go:97-103`).

### 3.5 EchoReply (`0x02`) — 23 (IPv4) or 35 (IPv6) bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 12 | txid (copied from the Echo) |
| 16 | 7 / 19 | observed source `AddrPort` of the Echo, as the relay saw it (§3.2) |

Parser requires `len ≥ 16` and a valid address (`relayproto.go:106-113`).

### 3.6 Bind (`0x10`) and Keepalive (`0x11`) — exactly 36 bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 16 | session id |
| 20 | 16 | MAC over bytes 0..19 |

The relay requires the length to be exactly 36 (`engine.go:565,596`).

### 3.7 Data (`0x20`)

UDP form (session-authenticated), 69..1569 bytes:

| Offset | Size | Field |
|---|---|---|
| 4 | 16 | session id |
| 20 | 32 | dst: destination's WireGuard public key |
| 52 | 1 | channel (1 or 2) |
| 53 | n (0..1500) | payload |
| 53+n | 16 | MAC over bytes 0..52+n |

TLS-stream form (no session id, no MAC), 37..1537 bytes:

| Offset | Size | Field |
|---|---|---|
| 4 | 32 | dst |
| 36 | 1 | channel |
| 37 | n (0..1500) | payload |

`ParseData` (`relayproto.go:184-206`) rejects: wrong type; (UDP) body shorter than 32; body
shorter than 33 after stripping; payload longer than 1500; channel not 1/2. A zero-length payload
is valid. Note the builder (`Data(..., key=nil, ...)`) emits the stream form; there is no flag in
the frame saying which form it is — the transport decides.

### 3.8 Deliver (`0x21`), 37..1537 bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 32 | src: sender's WireGuard public key (the key from the sender's tickets) |
| 36 | 1 | channel (copied from the Data frame) |
| 37 | n (0..1500) | payload (copied verbatim) |

The client parser requires `len ≥ 37` and payload ≤ 1500 and does **not** validate the channel
(`relayproto.go:219-225`); the daemon ignores channels other than 1/2 (`daemon.go:1072-1082`).

### 3.9 Status (`0x22`) — exactly 45 bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 1 | code (1..4) |
| 5 | 32 | dst the refused Data frame was for (all-zero when unknown, §7) |
| 37 | 8 | resume_at: uint64 BE Unix seconds; `0` = none |

(`relayproto.go:228-250`.) A parser MUST require exactly 45 bytes.

### 3.10 Punch (`0x30`) — 48 bytes; PunchAck (`0x31`) — 55 or 67 bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 32 | from: the sender's WireGuard public key |
| 36 | 12 | txid (Punch: random; PunchAck: copied from the Punch) |
| 48 | 7 / 19 | PunchAck only: observed source `AddrPort` of the Punch |

Parser requires `len ≥ 48` (and, for PunchAck, a valid address); trailing bytes ignored
(`relayproto.go:268-278`).

### 3.11 TLS stream framing

On the TLS connection every message — the JSON registration, the JSON reply, and every relayproto
frame afterwards — is framed as:

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | length L (uint16 BE) of what follows |
| 2 | L | message |

(`relayproto.go:286-289`.) `L = 0` is invalid. Limits:

- registration request (node → relay): the relay accepts `1 ≤ L ≤ 65535` (`engine.go:47,399`);
- every later frame in **either direction**: `1 ≤ L ≤ 4096` (`MaxStreamFrame`). The relay
  (`engine.go:428`) and client (`relaynet.go:353`) treat a violation as fatal and close the
  connection. The client also reads the **registration reply** with the 4096 limit
  (`relaynet.go:293`).

**Interop note:** the v0.2.0 client writes the length as `uint16(len(b))` without checking
(`relayproto.go:287`). A registration over 65535 bytes (roughly 1000 peers: each ticket dst costs
about 63 bytes after double base64) silently produces a corrupt frame. Implementations SHOULD
refuse to send a registration larger than 65535 bytes rather than truncate.

---

## 4. UDP vs stream: what may be sent where

| Frame | Over UDP | Over the TLS stream |
|---|---|---|
| Echo / EchoReply | yes | no (relay ignores non-Data on the stream) |
| Bind / Keepalive | yes | no |
| Data | UDP form (§3.7) | stream form (§3.7) |
| Deliver | yes (to the dst's bound UDP address) | yes |
| Status | yes (to the source address of the refused datagram) | yes (for Data received on the stream) |
| Punch / PunchAck | node ↔ node only | no |

A relay MUST ignore every node→relay stream frame that is not a well-formed stream-form Data
frame (`engine.go:432-438`), without closing the connection. A relay MUST silently ignore UDP
datagrams that are not frames or whose type it does not handle (`engine.go:554-590`).

---

## 5. TLS connection and registration

### 5.1 TLS

- Transport: TCP to the relay's `tls` endpoint (`api.RelayEndpoint{transport:"tls"}`).
- **TLS 1.3 only** on both sides (`engine.go:139`, `relaynet.go:276`).
- Relay server certificate: its node identity certificate chain (leaf + relay-tranche
  intermediate). The client MUST verify it against the **pinned mesh root** (from enrollment) as
  the only root and MUST verify the DNS name equals `api.Relay.identity`
  (`<name>.relay.<mesh_domain>`) (`relaynet.go:275-278`). Standard Go verification also requires
  the serverAuth EKU (see `01-pki.md`).
- Client certificate: the node identity certificate chain (leaf + tranche intermediate)
  (`daemon.go:1062-1069`). The relay MUST require it and verify it against its pinned root only
  (`tls.RequireAndVerifyClientCert`, `ClientCAs` = root; `engine.go:137-149`), which in Go also
  requires the clientAuth EKU. The relay then extracts the identity with `api.ParseIdentity`
  (subject `O=subspace node`, `serialNumber` = node id, `OU=owner=…`, `OU=tranche=…`;
  `core/api/api.go:382-398`). If that fails the relay closes the connection **without any
  reply** (`engine.go:394-398`).
- The relay does **not** consult revocation lists, node status or the certificate's tranche; it
  relies on ticket validity and the denylist (§6, `08` §6). Any node certificate chaining to the
  root (including another relay's) can open a connection; it can register only with tickets
  whose `src_node` is its own node id.
- The relay sets one deadline of **10 s** from the start of the connection (TCP accept) covering
  the TLS handshake, reading the registration and writing the reply (`engine.go:385`). The client
  uses a 10 s context for DNS resolution + TCP connect + TLS handshake, then a separate 10 s
  deadline for writing the registration and reading the reply (`relaynet.go:262,288`).
- Connection limit: if 4096 TLS connections are already being served, the relay accepts and
  immediately closes new TCP connections (`engine.go:368-373`).

### 5.2 Registration request (node → relay)

Immediately after the handshake the client MUST send exactly one stream-framed (§3.11) JSON
object `api.RelayRegister` (`core/api/api.go:238-240`):

| JSON name | Type | Encoding | Required | Meaning |
|---|---|---|---|---|
| `tickets` | object | `SignedTickets` | yes | the bundle from the client's current network map (`NetMap.tickets`), byte-for-byte |
| `tickets.payload` | string | std base64 (padded) of the JSON `Tickets` bytes | yes | signed bytes |
| `tickets.sig` | string | std base64 of a 64-byte Ed25519 signature | yes | signature over the raw payload bytes |

The client MUST send the `payload` bytes exactly as received from the coordinator (the signature
covers those bytes, not a re-encoding). The relay parses with Go `encoding/json` (unknown fields
ignored; field names matched case-insensitively).

If the relay cannot read this first frame (EOF, the 10 s deadline, or `L = 0`), it closes the
connection **without a reply** (`engine.go:399-402`). Only the JSON parse failure of a frame that
was read gets the `malformed registration` reply (§5.3 check 0).

`Tickets` (the decoded payload, `core/api/api.go:206-212`):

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
failure with the given `error` string (`engine.go:308-341`):

| # | Check | Error string |
|---|---|---|
| 0 | the request JSON parses | `malformed registration` (`engine.go:407-408`) |
| 1 | the relay has a ticket public key (from coordinator sync or its cache) | `relay has no ticket key yet` |
| 2 | `Ed25519.Verify(ticket_key, payload, sig)` succeeds **and** the payload parses as `Tickets` JSON; the ticket key must be exactly 32 bytes | `bad ticket signature` |
| 3 | `tickets.src_node == node id of the TLS client certificate` | `tickets are for another node` |
| 4 | `now < tickets.expires` (relay clock) | `tickets expired` |
| 5 | `len(src_key) == 32` | `malformed tickets` |
| 6 | `src_key` is not on the denylist | `denied` |

Notes:
- The signature is plain Ed25519 over the raw `payload` bytes, with **no context prefix**
  (unlike the network map, which uses `"subspace-netmap-v1\x00"`; `server/ca/ca.go:497-508`,
  `core/api/api.go:223-232`).
- **What binds the ticket to the connection is only check 3** (`src_node` = certificate node
  id). The relay does not know node WireGuard keys; `src_key` is taken from the ticket and becomes
  the registration's key. `issued` is not checked. `dsts` entries that are not 32 bytes are
  silently skipped (`engine.go:329-333`).
- The relay keeps exactly one ticket key. A registration verified under an older key stays valid
  after the key changes until it expires (`engine.go:171-178`).
- The `enabled` flag is **not** checked at registration: a disabled relay still accepts
  registrations (and answers Echo) but refuses Data with `Denied` (§8.2, `08` §7).

### 5.4 Registration reply (relay → node)

The relay MUST answer with one stream-framed JSON `api.RelayRegistered` (`core/api/api.go:243-248`):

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

Refusal example (the relay then closes the connection, `engine.go:412-416`):

```json
{"session":null,"key":null,"expires":"0001-01-01T00:00:00Z","error":"tickets expired"}
```

A client MUST treat a non-empty `error` as refusal, and MUST treat `session` ≠ 16 bytes or `key`
≠ 32 bytes as a malformed answer (`relaynet.go:301-306`). After a successful reply both sides
clear the deadline and the connection carries relayproto frames (§3.11) until either side closes
it. If writing the reply fails, the relay drops the new registration (`engine.go:419-422`).

The relay MUST NOT write any relayproto frame on the stream before the registration reply: the
client parses the first frame it reads as `RelayRegistered` JSON. (v0.2.0 makes the registration
visible to forwarding before writing the reply, so Deliver frames for the new registration may be
queued meanwhile; its stream writer starts only after the reply is written, `engine.go:337-348,
418-425`.) The registration's UDP session is likewise live before the reply, so a Bind that
overtakes the reply is accepted.

### 5.5 Session id, key and lifetime

- The relay MUST generate the 16-byte session id and the 32-byte MAC key from a CSPRNG for every
  successful registration (`engine.go:334-335`).
- A registration is keyed by `src_key`. **The newest registration for a key wins**: an existing
  registration for the same key is removed and its TLS connection closed (`engine.go:342-350`);
  its session id stops working (frames with it get `BadSession`).
- A registration ends when: its TLS connection closes (`engine.go:426,445-450`); its tickets
  expire (`now ≥ expires`; swept every 5 s, `engine.go:257-271`, and checked on every use,
  `engine.go:606,621`); it is superseded; or its key becomes denylisted (dropped at once on
  config apply, `engine.go:189-195`).
- The relay holds no state for a node after the registration ends.

---

## 6. UDP binding, Keepalive and Echo

### 6.1 Bind / Keepalive semantics (relay)

On a UDP Bind or Keepalive the relay (`engine.go:564-572`, `595-610`):

1. requires length exactly 36, a known session id, a valid MAC with that session's key and the
   registration not expired; otherwise it sends **Status(BadSession, dst = 32 zero bytes,
   resume 0)** to the datagram's source address and stops;
2. sets the registration's UDP binding to the datagram's source address (IPv4-mapped addresses
   unmapped) and `lastSeen = now`.

Bind and Keepalive are **processed identically**; the distinction is advisory. A binding is
**fresh** while `now − lastSeen < 60 s` (`BindFresh`). The relay sends deliveries to a node's UDP
binding only while it is fresh (§8).

### 6.2 Client binding behaviour

- A client MUST send **Bind** to the relay's UDP endpoint immediately after registering and then
  every 20 s while registered (`relaynet.go:316,362-378,380-403`).
- **Interop note:** the v0.2.0 client never sends `Keepalive` (`0x11`); it repeats `Bind` every
  20 s. Relays MUST accept both. docs/relay.md says "Bind + Keepalive every 20 s"; v0.2.0 sends
  Bind only.
- Bind is sent from the socket whose NAT mapping should receive deliveries: the WireGuard socket
  on the userspace datapath; the relay manager's own ephemeral UDP socket on the kernel datapath
  (§11).

### 6.3 Echo / EchoReply

- A relay MUST answer every well-formed Echo (exactly 16 bytes) with an EchoReply carrying the
  same txid and the source address the Echo arrived from, sent to that address
  (`engine.go:559-563`). Echo needs no registration, works while the relay is disabled, and is
  **not** counted against the cap (test `TestEcho`).
- A client sends an Echo with a fresh random txid to each relay's UDP endpoint right after
  registering and every 20 s **whether or not it is registered** (as soon as the UDP endpoint
  resolved) (`relaynet.go:366-378`). It remembers `(txid → relay, send time)`; entries older than
  20 s are discarded on the next tick (`relaynet.go:393-397`).
- On an EchoReply matching an outstanding txid the client records: `udpOK = now`,
  `rtt = now − sent`, `mapped = observed address` (`relaynet.go:412-426`). EchoReplies are
  matched by txid only, not by source address.

### 6.4 NAT classification (client)

`Manager.Mapped()` (`relaynet.go:600-637`): over all relays that have reported a mapping, collect
the distinct mapped `AddrPort`s and the relays' UDP host IPs. Result:

| Condition (in order) | `nat` |
|---|---|
| fewer than 2 distinct relay host IPs, or fewer than 2 relays with a mapping | `unknown` |
| exactly one distinct mapping | `endpoint-independent` |
| otherwise (mappings differ in address or port) | `symmetric` |

The mappings and classification are reported to the coordinator in `SyncRequest.mapped` and
`SyncRequest.nat` **only on the userspace datapath** (`daemon.go:322-324`); on the kernel datapath
the echo socket is not the WireGuard socket, so both fields are omitted. v0.2.0 never reports
`none`. A mapping, once learned, is kept until the relay object is replaced (on any map change
that alters relays or tickets).

---

## 7. Status codes

| Code | Name | Sent by relay when | resume_at | Client reaction (`relaynet.go:461-480`) |
|---|---|---|---|---|
| 1 | LimitReached | forwarding would exceed the daily cap (or cap = 0) | next cap-day boundary (§9) | mark relay exhausted until resume_at; excluded from `Usable` |
| 2 | NotRegistered | dst has no live registration on this relay | 0 | mark dst unreachable via this relay for 30 s |
| 3 | Denied | relay disabled; src or dst denylisted; dst ∉ sender's ticket `dsts` | 0 | mark dst unreachable via this relay for 30 s |
| 4 | BadSession | UDP Bind/Keepalive/Data with unknown session, bad MAC, wrong length (Bind/Keepalive) or expired registration; or Data from a registration that was superseded/expired | 0 | clear `udpOK` (fall back to TLS) and close the TLS connection to re-register |

The `dst` field is the Data frame's dst; for BadSession on Bind/Keepalive it is 32 zero bytes;
for BadSession on a UDP Data frame whose session/MAC check failed it is the dst parsed from the
**unauthenticated** frame, or zero if it does not parse (`engine.go:574-581`).

**Interop note:** a v0.2.0 client reacts to **any** BadSession arriving from the relay's UDP
address or on its stream, whatever its `dst`, by closing its TLS connection; it reconnects after
its per-relay back-off, which doubles from 2 s to 60 s and is never reset (§11.2). A relay SHOULD
therefore send BadSession only in the cases listed above; spurious ones push clients toward
minute-long relay outages.

A relay MUST NOT send a Status on success, for malformed frames (after authentication), for
queue-full drops, or for Echo. UDP Status frames go to the source address of the refused datagram;
stream Status frames go on the connection that carried the refused Data. A client matches a UDP
Deliver/Status to a relay by comparing the datagram's source with each relay's resolved UDP
address (IPv4-mapped unmapped) and ignores it if none matches (`relaynet.go:427-449`).
A relay MUST therefore send every UDP Deliver and Status **from the address and port of its
advertised `udp` endpoint** (v0.2.0 writes everything through its single listening socket,
`engine.go:526-550`). EchoReplies are matched by txid only, but their source still determines the
NAT mapping the client learns. **Interop note:** v0.2.0 binds the wildcard address (`:41900`); on
a multihomed host the kernel may pick a different source address for replies than the one the
`udp` endpoint resolves to; clients then silently drop every UDP Deliver and Status while their
Binds keep the relay's binding fresh, so traffic relayed to them is lost. Operators SHOULD bind
the advertised address (`--udp ADDR:PORT`).

---

## 8. Forwarding

### 8.1 Accepting Data

- **UDP Data** (`engine.go:573-589`): the relay MUST first authenticate it (session known, MAC
  valid, registration not expired; length ≥ 36) — failure → Status(BadSession) to the source.
  Then it parses it (§3.7); a malformed frame is dropped silently. The source address of a Data
  datagram is **not** checked against, and does not update, the binding.
- **Stream Data** (`engine.go:427-442`): parsed in stream form; malformed → ignored. The sender is
  the registration of that connection.

### 8.2 Decision order (`engine.go:615-648`)

For a Data frame from registration `src` to key `dst`, the relay MUST evaluate, under one lock:

1. `src` is no longer the current registration for its key, or `now ≥ src.expires` →
   **BadSession**.
2. relay not enabled, **or** `src.key` denylisted, **or** `dst` denylisted, **or** `dst` ∉
   `src`'s ticket `dsts` → **Denied**. (Only the **sender's** tickets are consulted; the
   destination's tickets need not list the sender. Coordinator tickets include reply-only peers
   for that reason.)
3. no registration for `dst`, or it has expired → **NotRegistered**.
4. Build `Deliver(src.key, channel, payload)`. If `dst` has a valid UDP binding and
   `now − dst.lastSeen < 60 s`: charge `len(Deliver)` bytes to the meter; if refused →
   **LimitReached**(next day); else send the Deliver datagram to the binding.
5. Otherwise (no fresh binding): charge `2 + len(Deliver)` bytes; if refused →
   **LimitReached**(next day); else enqueue on `dst`'s TLS stream. If the stream's 512-frame
   queue is full or closed, the frame is dropped and the charge **refunded**; no Status is sent.

The relay MUST forward payload and channel byte unmodified and MUST NOT forward to a destination
other than `dst`. A node may send to itself only if its own key is in its tickets (the coordinator
never includes it).

### 8.3 Delivery path choice

The delivery path is chosen per frame, by the **destination's** binding freshness only, regardless
of how the source sent. A client MUST therefore accept Deliver frames both on UDP (at the
address it bound) and on its TLS stream.

### 8.4 Rate limits

v0.2.0 has **no per-node or per-pair rate limit** at the relay. The only limits are: the daily
egress cap (§9), 4096 concurrent TLS connections, the 512-frame per-stream queue, 10 s stream
write timeout (a stalled reader's connection is closed, `engine.go:498-511`), and frame size
limits.

---

## 9. Daily egress cap (relay)

Source: `relay/engine/usage.go`, `engine.go:118-128,236-254,273-292`.

- **Configuration:** `RELAY_DAILY_CAP` (default `1GB`) and `RELAY_DAY_UTC_OFFSET` (default
  `+09:00`), parsed at start (`main.go:193-201`).
  - Cap grammar: trim, upper-case; optional suffix `TB`(10¹²) `GB`(10⁹) `MB`(10⁶) `KB`(10³) `B`(1)
    (decimal units); the number is a base-10 unsigned integer or a non-negative float (result
    truncated); spaces between number and unit allowed (`"2 kb"` = 2000). `0` refuses all
    relaying. Overflow (> about 1.8×10¹⁹) is an error.
  - Offset grammar: `Z` or `UTC`, or `±HH`, `±HHMM`, `±HH:MM` with `HH ≤ 14`, `MM ≤ 59`. Fixed
    offsets only; IANA zone names are rejected.
- **What counts:** only bytes the relay sends in **Deliver** frames: the whole Deliver frame for
  UDP (`len(Deliver)`, i.e. 37 + payload; IP/UDP headers not counted), and `2 + len(Deliver)`
  for the stream (length prefix included; TLS overhead not counted). Echo replies, Status frames,
  registration replies and refused frames do not count. Bytes are charged when the frame is
  handed to the UDP socket or the stream queue; a failed UDP write, or a queued stream frame
  whose connection later fails, is **not** refunded (only a full or closed queue at enqueue time
  is, §8.2).
- **Admission:** a frame is sent only if `bytes_today + size ≤ cap` (the relay never exceeds the
  cap). Otherwise the relay sends **LimitReached** with `resume_at` = the next `00:00` in the
  configured offset, as Unix seconds (e.g. offset `+09:00`, refused at `2026-11-20T10:00Z` →
  `resume_at = 2026-11-20T15:00:00Z`; test `TestCap`), and increments `cap_reached_total` by one
  **per refused frame**.
- **Day boundary:** the cap day is the calendar date (`YYYY-MM-DD`) of `now` in the fixed offset.
  When it differs from the stored day (checked on every charge, flush, snapshot and sync request),
  the counter resets to 0 (cap_reached_total is cumulative and never resets).
- **Warning (informative):** a log line once per day when bytes reach 80 % of the cap.
- **Persistence:** `usage.json` = `{"day","bytes","cap_reached_total"}` in the state directory,
  written atomically (temp file, fsync, rename, directory fsync) **every 5 s if changed** and on
  shutdown; loaded at start, so a restart within the same day resumes the counter (test
  `TestUsagePersistsAcrossRestart`). Up to 5 s of counting can be lost on a crash. Note:
  docs/relay.md says "at least every 10 s"; v0.2.0 flushes every 5 s.
- The usage is reported to the coordinator with every relay sync (`08` §4).

---

## 10. Hole punching (node ↔ node)

Source: `client/relaynet/magicsock.go`, `client/daemon/daemon.go:1114-1143`.

- Only the **userspace datapath** punches: its WireGuard socket is wrapped by `relaynet.Sock`,
  which demultiplexes relayproto frames (magic) from WireGuard and answers Punch.
- **Responder:** a node receiving a well-formed Punch (≥ 48 bytes) on its WireGuard socket MUST
  answer, to the datagram's source address, with `PunchAck(from = own WG public key, txid = the
  Punch's txid, observed = the Punch's source address)` (`magicsock.go:104-108`). There is no
  authentication and no check of the Punch's `from` field.
- **Prober:** every round (when more than 30 s have passed since the last round, checked every
  1 s) the node sends, for every peer currently in relay mode (§11), one Punch with a fresh random
  txid from its WireGuard socket to each of that peer's direct candidates (≤ 4)
  (`daemon.go:1136-1141`, `paths.go:265-275`, `magicsock.go:141-158`). Outstanding probes older
  than 30 s are forgotten.
- **Confirmation:** a PunchAck counts only if its txid matches an outstanding probe, its `from`
  equals the probed peer's key, and its source address equals the address probed
  (`magicsock.go:109-122`). Then the candidate is recorded as **confirmed** for that peer (only if
  the peer is still in relay mode). The `observed` field of PunchAck is not used by v0.2.0.
  **Interop note:** the v0.2.0 userspace socket is bound to `[::]` and `Sock.read` does not unmap
  the source (`magicsock.go:77-91`), so a PunchAck from an IPv4 peer arrives as
  `[::ffff:a.b.c.d]:port` and never equals the plain IPv4 candidate it probed. In practice a
  v0.2.0 node confirms punches only to IPv6 candidates; relayed IPv4 peers stay on the relay
  (rules 1–2 of §11.5). The wire behaviour (answering Punch, the PunchAck it sends) is unaffected;
  a new client SHOULD compare unmapped addresses.
- Kernel-datapath nodes neither send nor answer Punch (the kernel owns their WireGuard socket and
  drops non-WireGuard datagrams). Nodes older than v0.2.0 do not answer Punch either.

---

## 11. Client path selection

### 11.1 Inputs

From each network map (`daemon.go:395-452`):

- per peer, **direct candidates** = `[pickEndpoint(peer.endpoints, self.public_addr, local
  prefixes)]` followed by `peer.endpoints` in map order, de-duplicated (invalid addresses dropped)
  and truncated to the first **4** (`paths.go:118-153`); see `05-datapath.md` for `pickEndpoint`;
- `NetMap.relays` and `NetMap.tickets`, given to the relay manager only if the map is not
  quarantined and its lease has not expired; otherwise the manager is given no relays (all relay
  connections close).

### 11.2 Relay manager lifecycle

- `Update(relays, tickets)` (`relaynet.go:158-190`): if the tickets' `payload` bytes differ from
  the previous map's (or tickets are absent), **every** relay connection is closed and restarted;
  otherwise only relays whose JSON description changed (or that disappeared) are restarted.
  **Interop note:** tickets carry `issued = map build time`, so every new map version restarts
  every relay connection: the old connection is closed and a new one dials and re-registers
  **at once** (the reconnect back-off applies only after a failed or ended session of the same
  relay object). Relays MUST tolerate frequent re-registration; the newest-wins rule (§5.5) makes
  this safe whichever of the two connections the relay sees first.
- Per relay (`relaynet.go:233-345`):
  1. Requires a `tls` endpoint (the first one listed); a relay without one is never used.
  2. Resolves the TLS host (IP literal or DNS name, first address used) and, if present, the first
     `udp` endpoint's host (first address, unmapped) — the UDP address is fixed for this
     connection attempt.
  3. TLS-dials with the node certificate, `ServerName = relay.identity`, TLS 1.3, pinned root.
  4. Registers (§5.2), records session/key, sends Bind + Echo at once (§6).
  5. Reads stream frames (Deliver, Status) until the connection ends. A timer closes the connection
     **30 s before `expires`** to force re-registration.
  6. On any error or close: wait the backoff (2 s, doubling to 60 s; **not reset** after a
     successful session within the same relay object) and repeat with the **same tickets** the
     relay object was started with. (In practice a newer map replaces the object before the tickets
     expire, since map leases are 24 h and maps change far more often.)
- Every 20 s for every relay: Bind (if registered) and Echo (if the UDP address is known).

### 11.3 Sending through a relay (`relaynet.go:488-511`)

- UDP is used when `now − udpOK < 60 s` (an EchoReply arrived within the last 60 s), the UDP
  address is valid, and the relay is registered: send the UDP-form Data (session + MAC) to the
  relay's UDP address, from the shared socket (§11.6).
- Otherwise, if the TLS connection is up: write the stream-form Data, length-prefixed, with a 5 s
  write deadline (writes serialized per connection).
- Otherwise: the send fails (`relay unavailable`) and the datagram is dropped.

### 11.4 Relay choice (`relaynet.go:519-555`, `paths.go:240-252`)

`Usable(dst)` lists relays that are registered, not exhausted (`now > exhaustedUntil`) and not
marked unreachable for `dst` (`now > unreachable[dst]`), sorted by `priority` ascending, then
measured echo RTT ascending (no RTT yet = 1 h), then name. The relay for a packet is
`Usable(dst)[0]`, evaluated **per packet** (WireGuard datagrams and PQ messages alike). A UDP path
is not required for a relay to be usable.

### 11.5 Per-peer state machine (`paths.go:175-238`)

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
| 5 | mode = relay ∧ not live | if `now − since < 15 s`: wait. Else, if the peer has candidates, go back to candidate 0 (mode `direct`); otherwise just reset `since` |

Endpoint changes are pushed to the datapath (`SetEndpoint`) only when the endpoint actually
changes. Initial endpoint when a peer is first configured: the last endpoint set, else candidate
0, else the relay endpoint (`paths.go:156-170`).

Effective timeline for a peer with N ≤ 4 candidates and no handshake: about `5 s × N` walking
candidates, then 15 s on the relay, then back to candidate 0, repeating. With a live relayed
session the peer stays on the relay and is probed every ~30 s (§10); a confirmed punch moves it to
`punched`.

Note: docs/relay.md describes "re-check the lowest-priority relay every 60 s"; v0.2.0 has no such
timer — relay choice is re-evaluated per packet (§11.4) and status-driven exclusions last 30 s or
until `resume_at`.

### 11.6 Datapath integration

**Userspace datapath** (`magicsock.go`): one UDP socket (the WireGuard port) carries WireGuard,
relayproto frames and punch probes. Inbound datagrams starting with the magic are handled as
control (Punch → PunchAck; PunchAck → confirmation; everything else → relay manager); others go to
WireGuard. A relayed peer's WireGuard endpoint is a **virtual address** in `fd73:7562:7370::/48`
(ULA, never routed): bytes 12..15 hold a per-peer counter (from 1, stable for the daemon session),
port `1` for WireGuard and `2` for PQ (`paths.go:26-115`). WireGuard writes to a virtual address
become `Data(channel 1)` via the best relay; Deliver(channel 1) is injected into WireGuard as if
received from the source peer's virtual address, so WireGuard roaming moves peers between paths
without new handshakes.

**Kernel datapath** (`forwarder.go`): the kernel owns the WireGuard socket, so:
- the relay manager uses its **own** ephemeral UDP socket (all addresses, OS-chosen port) for
  Echo, Bind, UDP Data and receiving Deliver/Status (`relaynet.go:114-125`);
- for each relayed peer the forwarder opens a UDP socket on `127.0.0.1:<ephemeral>` and that
  becomes the peer's kernel WireGuard endpoint. Datagrams arriving there **from
  `127.0.0.1:<wg port>` only** are sent as `Data(channel 1)` to the peer via `RelayFor(peer)`;
  other sources are ignored. Deliver(channel 1) from the peer is written from that same socket to
  `127.0.0.1:<wg port>`, so the kernel sees a consistent endpoint and roams to a direct address by
  itself when the peer appears there. Sockets of peers no longer in the map are closed.
- No punching and no Mapped/NAT reporting on this datapath.

**PQ messages** (both datapaths, `daemon.go:426-431,1079-1080,1101-1110`): each peer's PQ
endpoint list starts with its virtual PQ address (`…:2`); PQ frames addressed there are sent as
`Data(channel 2)` via `RelayFor(peer)`, and Deliver(channel 2) is injected into the PQ exchange as
coming from the source's virtual PQ address. PQ framing is in `06-pq-psk.md`.

---

## 12. Normative requirements summary

### 12.1 Relay MUST

1. Listen on UDP and TCP; require TLS 1.3 with a verified client certificate chaining to the
   pinned mesh root, present its relay identity chain, and extract the node identity with the
   `ParseIdentity` rules (§5.1).
2. Read exactly one registration (≤ 65535 bytes, stream-framed JSON) within 10 s of accepting the
   connection, validate it in the order of §5.3, and answer with `RelayRegistered` (§5.4); close
   the connection after a refusal.
3. Generate a fresh random 16-byte session id and 32-byte MAC key per registration; let the newest
   registration per WireGuard key win and close the superseded connection.
4. Verify the length, session and truncated HMAC-SHA-256 MAC (constant time) of every UDP Bind,
   Keepalive and Data frame, answering failures with Status(BadSession) to the source (§6.1, §7).
5. Treat Bind and Keepalive identically: set the binding to the source address and refresh
   `lastSeen`.
6. Answer every well-formed Echo with EchoReply to its source, regardless of registration,
   enablement or cap, and not count it as egress.
7. Apply the forwarding decision order of §8.2 exactly, including Status codes and `resume_at`.
8. Deliver over UDP only to a binding refreshed within the last 60 s, else over the destination's
   TLS stream; never block forwarding on a slow stream (bounded queue, drop + refund).
9. Enforce the daily egress cap as specified in §9 (bytes counted, never exceed, fixed-offset day,
   persisted counter), and send LimitReached with the next day boundary.
10. Drop registrations whose tickets expired (at least every 5 s and on every use) and, at once,
    registrations whose key becomes denylisted.
11. Forward payload and channel unmodified; accept only channels 1 and 2 and payloads ≤ 1500 bytes;
    reject stream frames of length 0 or > 4096 after registration by closing the connection.
12. Ignore non-Data frames on the stream and unknown/malformed UDP frames without replying (except
    the BadSession cases).
13. Write the registration reply before any other frame on the stream (§5.4), and send every UDP
    EchoReply, Deliver and Status from the address and port of its advertised `udp` endpoint (§7).

### 12.2 Client MUST

1. Connect to every relay in a non-quarantined, unexpired map that has a `tls` endpoint, verify the
   relay certificate against the pinned root and `relay.identity`, and present its node
   certificate chain (TLS 1.3).
2. Send the map's `tickets` verbatim as `RelayRegister` in the first stream frame, and refuse to
   use a reply with an `error` or wrong-length `session`/`key`.
3. Re-register before `expires` (v0.2.0: 30 s before) and whenever the map's tickets change.
4. Send Bind to the relay's UDP endpoint right after registering and at least every 20 s (relays
   consider a binding fresh for only 60 s), from the socket on which it wants deliveries.
5. Use UDP Data only while the UDP path is confirmed (EchoReply within 60 s), otherwise use the TLS
   stream; accept Deliver on both.
6. Honour Status: LimitReached → stop using that relay until `resume_at`; NotRegistered/Denied →
   avoid that relay for that destination for a while (v0.2.0: 30 s); BadSession → re-register.
7. Choose relays by `priority` ascending first (v0.2.0 tie-breaks: RTT, then name).
8. Treat relayed WireGuard and PQ payloads exactly as if received directly from the peer (they are
   authenticated end to end; the Deliver `src` key only selects the peer).
9. On the userspace datapath, answer Punch frames on the WireGuard socket with PunchAck (§10).
10. Report `mapped`/`nat` only when the echoes were sent from the WireGuard socket.

---

## 13. Compatibility (informative but relevant to interop)

- Clients older than v0.2.0 do not register with relays and do not answer Punch. A v0.2.0 node
  relaying to such a peer gets `NotRegistered` and keeps walking direct candidates.
- A v0.1.x coordinator sends maps without `relays`/`tickets`; a v0.2.0 client then runs no relay
  connections (`Update(nil, nil)`), and path selection keeps retrying direct candidates.
- relayproto is version 1 (magic byte 2). There is no version negotiation; a future version would
  change the magic.

---

## 14. Interop notes and docs/code differences (summary)

- **Interop note:** registrations > 65535 bytes are silently truncated by the v0.2.0 client (§3.11).
- **Interop note:** the client reads the registration *reply* with a 4096-byte limit; a relay
  must keep the reply small (it is ~150 bytes).
- **Interop note:** v0.2.0 clients send Bind every 20 s and never Keepalive (§6.2).
- **Interop note:** every new map restarts all relay connections (§11.2).
- **Interop note:** BadSession Status for a bad UDP Data frame echoes the dst from the
  unauthenticated frame and is sent to an unauthenticated source address (a small reflection).
  Echo is also unauthenticated (16 → 23/35 bytes).
- **Interop note:** the client's per-relay reconnect backoff is never reset after a successful
  session (§11.2).
- docs/relay.md vs v0.2.0: usage flush every 5 s (doc: 10 s); kernel-datapath echoes from a
  separate ephemeral socket and no Mapped/NAT report (doc: from the PQ socket); no 60 s relay
  re-check timer; userspace socket code is `client/relaynet/magicsock.go` (doc:
  `client/magicsock`).

## 15. Open questions

- Ticket key rotation: v0.2.0 has no rotation mechanism (see `08` §5); behaviour during a rotation
  (relays keep one key; registrations verified under the old key survive until expiry, new
  registrations with old-key tickets fail with `bad ticket signature`) is derived from code, not
  exercised by any test.
- `RelayRegistered.expires` equals the ticket expiry; the client does not check it against its own
  clock beyond scheduling re-registration (a negative timer fires at once).
