<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 06 — Post-quantum PSK exchange (subspace v0.5.8)

Copyright (c) 2026, Mirae Research.

Every pair of peers runs an ML-KEM-768 key exchange over UDP and installs the result as the
WireGuard pre-shared key (PSK) for that pair (Rosenpass-style PSK injection). This document is the
complete wire and behavioral contract: cryptography (`core/pqpsk/pqpsk.go`), the authenticated
Init wrapper (`client/pq/auth.go`), UDP framing (`client/pq/frag.go`), state machines
(`client/pq/pq.go`), and daemon wiring (`client/daemon/apply.go`, `client/daemon/wiring.go`,
`client/daemon/daemon.go`). How the PSK is used by WireGuard is in `05-datapath.md` §7; relay
transport (`ChannelPQ`) in `07-relay-protocol.md`.

Citations are `path:LINE` relative to the v0.5.8 snapshot (commit f90ed2f). **v0.5.8 changes no
message and no key. It changes whom a node answers, how a message may be cut into datagrams,
and when and where an exchange is started.** The message layouts and the key schedule of §3–§5
are those of v0.5.5 – v0.5.7; `core/pqpsk` changed only by a lock that makes a pending exchange
safe to wipe while a response is being checked against it (`core/pqpsk/pqpsk.go:105-118,172-186,341-348`,
upstream commit ab93053), and the vectors of §9.1 – §9.4 are unchanged. What changed:

- **A plain Init2 is answered by nobody** (§3, §6.2, §7.2). Every Init a v0.5.8 node sends is
  an InitAuth, and an Init2 that arrives without the wrapper is dropped in reassembly, whatever
  the map shows of the sender. v0.2.0 and v0.2.1 clients, which completed the exchange with a
  v0.5.7 node over plain Init2, get no PSK from a v0.5.8 node (§10.2).
- **Two fragments of 1200 bytes** as well as three of 1100 (§6.1, §7.9): both are taken from
  anyone; the larger cut is sent only as the first Init of an exchange to a peer whose map
  version is a release from v0.5.8 on, and as the answer to an Init that came in it. A v0.5.7
  node drops it.
- **Either side rotates** (§7.3): the side without the lower key starts a rotation 8 s after
  the PSK was due (`lateStart`). The lower key's exchange still wins a crossing, and that side
  now sends its own Init, or its InitConf, again to where the peer's Init came from.
- **Where attempts go** (§7.8): the relay path is one target among others, never the only one
  while the peer has direct addresses; a rotation goes first only to where the peer last
  answered *directly*; the InitConf follows the Resp2 down every path it came by.
- **What an outsider can make a node do** (§6.2, §7.11): reassembly is limited per IPv4 address
  or IPv6 /64; finding an Init's sender by trial MAC has a budget; what goes to a peer through a
  relay has per-peer budgets; an Ack is resent only for the InitConf that was accepted, a
  bounded number of times; a copy of an Init is answered once per source; an InitConf is
  checked against every peer waiting on its session id.
- **Time** (§7.4, §7.10): no 1 s tick, but a timer set for what is due next; ages count time
  asleep; `KickAll` (wake, network change), `Seen` (a valid WireGuard initiation from the peer)
  and `Renew` (the map shows the peer's daemon started over) start exchanges early; a PSK that
  fails closed also ends the peer's WireGuard sessions; a peer whose clock is more than 2
  minutes off is named in the log.

v0.5.7 changed when an initiator retries (the back-off of §7.8); v0.5.6 changed nothing in this
chapter. **v0.5.5 removed the v1 exchange**: the two-message exchange of message types 1 and 2,
which v0.2.0 – v0.5.4 still spoke with peers on a release below v0.2.0. One exchange is left,
the four-message one that v0.2.0 introduced as "v2", and this document specifies it as *the*
exchange. Its messages, key schedule and framing at 1100 bytes are those of v0.5.4, bit for
bit. Names from the time there were two survive on the wire and in the source, and are kept
here: the messages `Init2` and `Resp2`, the `" v2"` in the transcript label (§4.1), and `LABEL`
itself, which ends in `-v1`. None of them is a version a peer can choose. What a v0.5.8 node does
with a type 1 or type 2 message is in §3.5; what was removed, and how v0.5.4 and earlier differ,
is in §10.

---

## 1. Overview

```
I -> R  InitAuth  (type 7, 2354 B) = MAC-wrapped Init2 (type 3, 2329 B)
R -> I  Resp2     (type 4, 2201 B)
I -> R  InitConf  (type 5,   25 B)  R installs PSK
R -> I  Ack       (type 6,   25 B)  I installs PSK, rekeys WireGuard
```

Up to v0.5.7 the first message was a plain Init2 instead of the InitAuth toward a peer the map
showed on a release below v0.3.0, and such a peer's plain Init2 was answered. A v0.5.8 node does
neither (§7.2).

- Each node has a **static ML-KEM-768 key pair** used only for authentication. The public half
  (1184-byte encapsulation key) is registered at enrollment and distributed in the signed NetMap as
  `peers[].mlkem_static_pubkey` (`core/api/api.go:476`; `client/daemon/daemon.go:1024-1026`), or,
  since v0.5.8 and to a client that asks for it, by its SHA-256 in `mlkem_static_sha256`, which
  the client resolves to the key it holds before the exchange sees it (`core/api/api.go:206-231,477-482`;
  `03-node-api.md`). The private half is persisted as its 64-byte seed `d‖z` (FIPS 203
  key-generation seed, Go `DecapsulationKey768.Bytes()`), `core/pqpsk/pqpsk.go:90-100`.
- Each exchange uses a fresh **ephemeral ML-KEM-768** key pair generated by the initiator.
- `psk = HKDF-SHA256(ss_E ‖ ss_R ‖ ss_I, salt = transcript_hash)`; the WireGuard key and the
  static ML-KEM keys of both sides are bound by the transcript. The coordinator never sees the PSK.
- **New in v0.3.0; required of every peer since v0.5.8:** the Init2 travels inside an
  **InitAuth** wrapper (type 7) carrying a timestamp and a MAC keyed from the X25519
  static-static secret of the two WireGuard keys. The responder checks it before any ML-KEM work
  (§3.4, §7.5). The inner Init2 and everything after it (Resp2, InitConf, Ack, the key schedule)
  are unchanged. Up to v0.5.7 a node still sent and accepted plain Init2 with a peer its map
  showed on a release below v0.3.0.
- **Changed in v0.5.4 (unchanged since):** when both sides have an exchange under way with each
  other, the one started by the lower WireGuard key wins for as long as it is in flight, so that
  both ends install the same PSK (§7.3).
- **Removed in v0.5.5:** the v1 exchange (types 1 and 2: an Init and a Resp only, the responder
  installing the PSK on the Init). A node on v0.5.5 or later sends neither type and drops both unread (§3.5).
  A peer that speaks only v1, which is every client before v0.2.0, completes no exchange with it:
  no PSK, so no traffic between the two (§10.2).
- **Changed in v0.5.7:** an initiator's retries back off, up to one attempt every 5 minutes
  toward a peer that shows no sign of itself (§7.8).
- **Changed in v0.5.8:** the side that does not hold the lower key also rotates, 8 s late
  (§7.3); InitAuth and Resp2 may travel in two fragments of 1200 bytes (§7.9); a node whose map
  shows that a peer's daemon started over replaces the PSK with it at once (§7.10). Toward a
  v0.5.7 peer, a v0.5.8 node sends nothing that v0.5.7 cannot read, except when its map wrongly
  shows that peer on v0.5.8 or later (§7.9).

---

## 2. Notation and primitives (normative)

| Symbol | Meaning |
|---|---|
| `ML-KEM-768` | FIPS 203. `ek` 1184 B, `ct` 1088 B, shared secret 32 B. Decapsulation key from 64-byte seed `d‖z`. Go `crypto/mlkem`. |
| `Encaps(ek) → (ss, ct)` | FIPS 203 `ML-KEM.Encaps` with 32 fresh random bytes `m`. |
| `HKDF(ikm, salt, info, L)` | RFC 5869 HKDF-SHA-256 (extract with `salt`, expand with `info`) → `L` bytes. Go `crypto/hkdf.Key(sha256.New, ikm, salt, info, L)`. |
| `HMAC(k, x)` | HMAC-SHA-256. `[:16]` = first 16 bytes. |
| `AEAD` | ChaCha20-Poly1305 (RFC 8439), 32-byte key, 12-byte nonce, 16-byte tag (`core/crypto/chacha20poly1305`). |
| `‖` | byte concatenation |
| `u32be(n)` | 4-byte big-endian unsigned integer |
| `LABEL` | ASCII `subspace-pq-psk-v1` (18 bytes, no terminator) (`core/pqpsk/pqpsk.go:65`) |
| `WG_I`, `WG_R` | 32-byte WireGuard (X25519) public keys of initiator / responder |
| `SPK_I`, `SPK_R` | 1184-byte static ML-KEM-768 encapsulation keys |
| `sid` | 8 random bytes chosen by the initiator per exchange |
| `X25519(sk, pk)` | RFC 7748 X25519 (Go `crypto/ecdh`); fails on an all-zero result (low-order `pk`) |
| `wg_sk` | a node's 32-byte WireGuard (X25519) private key |
| `u64be(n)` | 8-byte big-endian unsigned integer |

All labels below are ASCII byte strings without length prefix or terminator.

---

## 3. Messages (normative)

Constants: `sidSize = 8`, `ekSize = 1184`, `ctSize = 1088`, `idCTSize = 48` (32 + 16 tag),
`tagSize = 16` (`core/pqpsk/pqpsk.go:48-63`).

| Type byte | Name | Direction | Size (bytes) | Notes |
|---|---|---|---|---|
| 1 | — | — | — | **retired** (the v1 Init until v0.5.4): never sent, dropped on receipt (§3.5) |
| 2 | — | — | — | **retired** (the v1 Resp until v0.5.4): never sent, dropped on receipt (§3.5) |
| 3 | Init2 | I → R | 2329 | **since v0.5.8 only inside an InitAuth**: never sent bare, and a bare one is dropped in reassembly (§6.2). Up to v0.5.7 sent and accepted bare with a peer shown on a release below v0.3.0 |
| 4 | Resp2 | R → I | 2201 | |
| 5 | InitConf | I → R | 25 | |
| 6 | Ack | R → I | 25 | |
| 7 | InitAuth | I → R | 2354 (25 + Init2) | toward every peer (since v0.5.8; §7.2); defined in `client/pq`, not `core/pqpsk` |

"Init", where it stands alone below, means an Init2 inside an InitAuth.

### 3.1 Init2 (2329 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | type: 3 |
| 1 | 8 | `sid` |
| 9 | 1184 | `epk_I`: ephemeral ML-KEM-768 encapsulation key |
| 1193 | 1088 | `ct_R`: ML-KEM ciphertext to `SPK_R` |
| 2281 | 48 | `id_ct`: `AEAD-Seal(key = K_id, nonce = 0^12, plaintext = WG_I, ad = bytes[0:2281])` (32-byte ciphertext ‖ 16-byte tag) |

where `(ss_R, ct_R) = Encaps(SPK_R)` and
`K_id = HKDF(ikm = ss_R, salt = sid, info = LABEL ‖ " identity", 32)` (`core/pqpsk/pqpsk.go:188-221`).
The associated data is the whole message before `id_ct`, including the type byte.

### 3.2 Resp2 (2201 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | type: 4 |
| 1 | 8 | `sid` (copied from the Init2) |
| 9 | 1088 | `ct_E`: ciphertext to `epk_I` |
| 1097 | 1088 | `ct_I`: ciphertext to `SPK_I` |
| 2185 | 16 | `confirm` |

(`core/pqpsk/pqpsk.go:310-316`)

### 3.3 InitConf / Ack (25 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | type: 5 (InitConf) or 6 (Ack) |
| 1 | 8 | `sid` |
| 9 | 16 | tag: `t_initconf` (type 5) or `t_ack` (type 6) |

(`core/pqpsk/pqpsk.go:147-157`)

### 3.4 InitAuth (type 7, 2354 bytes) — v0.3.0+

(`client/pq/auth.go:19-26`)

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | type: 7 |
| 1 | 8 | `ts`: `u64be` of the sender's clock in **Unix nanoseconds** at sealing |
| 9 | 16 | `mac` |
| 25 | 2329 | a complete Init2 message (§3.1, type byte 3) |

```
K_auth = HKDF(ikm  = X25519(wg_sk_self, WG_peer),
              salt = min(WG_I, WG_R) ‖ max(WG_I, WG_R),     # the two 32-byte public keys, bytewise order
              info = "subspace-pq-init-auth",               # 21 bytes
              L    = 32)
mac    = HMAC(K_auth, WG_I ‖ ts ‖ init2)[:16]               # WG_I = the sender's (initiator's) public key
```

Both sides derive the same `K_auth` (`initKey`, `client/pq/auth.go:141-164`; `initMAC`,
`client/pq/auth.go:201-207`; `sealInit`, `client/pq/auth.go:209-217`). Note the HKDF **salt** is the
sorted key pair and the info is the fixed label;
the key does not depend on the ML-KEM keys. A node computes `K_auth` for every peer when the peer
set is built (`SetPeers`, `client/pq/pq.go:330`; `SetIdentity`, `client/pq/auth.go:123-139`). If
X25519 fails (a low-order peer key) the peer has no `K_auth`: wrapped Inits from it can't match,
and **since v0.5.8** the node starts no exchange with it at all (`client/pq/pq.go:708`); up to
v0.5.7 it sent such a peer plain Init2.

The Init2 inside is built exactly as in §5.1 and is the one the transcript (§4.1) covers; the
wrapper is **not** part of the transcript, so InitAuth changes nothing in Resp2, InitConf, Ack or
the PSK. Only Init2 is ever wrapped: a type-7 message whose inner type is not 3 is dropped, after
its timestamp and MAC have been recorded as the peer's last (`client/pq/auth.go:305-307`,
`client/pq/pq.go:1118-1120`).

### 3.5 Retired types 1 and 2

Type bytes 1 and 2 were the Init and the Resp of the v1 exchange, which v0.5.5 removed (§10).
No message has either type any more, and the numbers are not free: upstream marks them "removed
in v0.5.5, never to be reused" (`core/pqpsk/pqpsk.go:45-47`).

- A client MUST NOT send a message whose type byte is 1 or 2, to any peer and whatever that
  peer's `client_version`, and MUST NOT give either number to another message.
- A client MUST NOT answer a type 1 message, and MUST NOT install, replace or discard a PSK, or
  any state of an exchange in progress, because of a type 1 or type 2 message.
- **What v0.5.8 does** (as v0.5.5 – v0.5.7; `client/pq/frag.go:112-116,245-260`): neither type
  may come in any number of fragments (`countOK` has no case for them), so the first fragment of
  such a message fails the check of §6.2 step 3 and is dropped, and the message is never
  assembled. That holds on the UDP socket and on relay channel 2 alike; both feed the same
  reassembly (`client/pq/pq.go:931-935,1010-1013`). The other fragments carry no type byte and
  are kept as an incomplete reassembly until it expires or is evicted (§6.2 step 5); that is all
  the state the message leaves. Nothing is decrypted or logged, nothing is sent back, no budget
  of §7.11 is used, and an exchange in progress with the sender goes on. There is no other way
  in: the handler has no case for either type (`client/pq/pq.go:1019-1045`), and an InitAuth is
  dropped unless the message inside is an Init2 (§3.4). `core/pqpsk` refuses both as malformed:
  `Respond2` whatever is not type 3, `SessionOf` and `Finish2` whatever is not type 4
  (`core/pqpsk/pqpsk.go:264-266,320-324,334-337`). **Since v0.5.8 a bare Init2 (type 3) meets
  the same silence** (§6.2 step 3): it has no fragment count either.
- Upstream's vectors: a copy of an Init2 with type byte 1, sent to a live responder, installs
  nothing (`TestReplayedInitChangesNothing`, `client/pq/pq_test.go:229-262`); `Respond2`,
  `Finish2` and `SessionOf` refuse messages whose type byte was set to 1 or 2
  (`TestV2Confirmation`, `core/pqpsk/pqpsk_test.go:186-200`); a bare Init2 is neither answered
  nor processed, also when handed to the handler directly (`TestUnauthenticatedInitRefused`,
  `client/pq/pq_test.go:264-295`). The generator of §9 adds a well-formed v1 Init, built as
  v0.5.4 built it, and a bare Init2 in either cut, against a live v0.5.8 responder.
- **Interop note (who still sends them):** a v0.5.8 node is sent v1 Inits (type 1) by clients
  before v0.2.0, which have no other exchange, and by v0.2.1 – v0.5.3 clients for as long as
  their map does not show the v0.5.8 node's version (§10.1); and bare Init2 by v0.2.0 and v0.2.1
  clients, and by v0.3.0 – v0.5.7 clients whose map shows the v0.5.8 node on a release below
  v0.3.0 (a wrong map). All get the same silence, and nothing tells the sender why: it sees no
  Resp, forgets its pending Init after its own timeout and sends another.

---

## 4. Key schedule and transcript (normative)

### 4.1 Transcript hash

```
th = SHA-256( LABEL ‖ " v2"
              ‖ u32be(32)   ‖ WG_I
              ‖ u32be(32)   ‖ WG_R
              ‖ u32be(1184) ‖ SPK_I
              ‖ u32be(1184) ‖ SPK_R
              ‖ u32be(2329) ‖ init          // the complete Init2 message, type byte included
              ‖ u32be(1088) ‖ ct_E
              ‖ u32be(1088) ‖ ct_I )
```

(`core/pqpsk/pqpsk.go:223-233`). The `" v2"` suffix is 3 bytes (space, `v`, `2`) appended
directly after `LABEL` without a length prefix; the hashed prefix is thus the 21 bytes
`subspace-pq-psk-v1 v2`. Since v0.5.5 the suffix is unconditional. (Up to v0.5.4 it was written only
when the Init was of type 3, which gives the same bytes for every transcript that still exists.)
The roles are fixed by who sent the Init, not by key order.

### 4.2 Derivation

```
okm        = HKDF(ikm = ss_E ‖ ss_R ‖ ss_I, salt = th, info = LABEL ‖ " psk+confirm", 64)
psk        = okm[0:32]
K_c        = okm[32:64]
confirm    = HMAC(K_c, th)[:16]
t_initconf = HMAC(K_c, "initiator confirm" ‖ th)[:16]
t_ack      = HMAC(K_c, "responder ack" ‖ th)[:16]
```

(`core/pqpsk/pqpsk.go:235-258`). All tag comparisons are constant-time.

`ss_E` (from `ct_E`, ephemeral) provides forward secrecy; `ss_R`, `ss_I` (static) provide mutual
authentication.

---

## 5. Cryptographic procedures (normative)

### 5.1 Initiator: create Init2

```
initiate(WG_R, SPK_R):
    ekR  = parse_ek(SPK_R)                 or fail Malformed
    esk  = ML-KEM-768.KeyGen()             # fresh ephemeral
    (ss_R, ct_R) = Encaps(ekR)
    sid  = random(8)
    hdr  = [3] ‖ sid ‖ esk.ek ‖ ct_R
    msg  = hdr ‖ AEAD-Seal(K_id(ss_R, sid), 0^12, WG_I, ad = hdr)
    pending = {sid, WG_R, SPK_R, esk, ss_R, init = msg}
    return msg
```

(`core/pqpsk/pqpsk.go:196-221`)

### 5.2 Responder: Init2 → Resp2

```
respond(msg):
    require len(msg) == 2329 and msg[0] == 3                else Malformed
    sid, epk_I, ct_R, id_ct = split(msg)
    ss_R = Decaps(dk_static, ct_R)                          else Malformed
    WG_I = AEAD-Open(K_id(ss_R, sid), 0^12, id_ct, ad = msg[0:2281])   else Decrypt
    SPK_I = lookup(WG_I)  (must be a current peer in the NetMap)        else UnknownPeer
    parse_ek(SPK_I) else UnknownPeer;  parse_ek(epk_I) else Malformed
    (ss_E, ct_E) = Encaps(epk_I)
    (ss_I, ct_I) = Encaps(SPK_I)
    th = transcript(WG_I, WG_R=self, SPK_I, SPK_R=self, msg, ct_E, ct_I)
    psk, confirm, t_initconf, t_ack = derive(ss_E, ss_R, ss_I, th)
    resp = [4] ‖ sid ‖ ct_E ‖ ct_I ‖ confirm
    return resp, {sid, peer = WG_I, psk, t_initconf, t_ack}
```

`parse_ek` is the FIPS 203 encapsulation-key check (Go `mlkem.NewEncapsulationKey768`: length 1184
and the modulus check). (`core/pqpsk/pqpsk.go:260-317`)

### 5.3 Initiator: Resp2 → result

```
finish(pending, resp):
    require len(resp) == 2201 and resp[0] == 4              else Malformed
    require resp[1:9] == pending.sid and pending not wiped  else Session
    ss_E = Decaps(pending.esk, ct_E)                        else Malformed
    ss_I = Decaps(dk_static, ct_I)                          else Malformed
    th = transcript(WG_I=self, WG_R=pending.WG_R, SPK_I=self, SPK_R=pending.SPK_R,
                    pending.init, ct_E, ct_I)
    psk, confirm', t_initconf, t_ack = derive(ss_E, pending.ss_R, ss_I, th)
    require confirm' == resp[2185:2201]                     else Decrypt (pending kept!)
    wipe pending (esk, ss_R)
    return {sid, peer = WG_R, psk, t_initconf, t_ack}
```

On any failure the pending state is **kept**: `sid` is visible on the wire, so a forged response
must not cancel the exchange (`core/pqpsk/pqpsk.go:329-369`).

### 5.4 Confirmation messages

- InitConf = `0x05 ‖ sid ‖ t_initconf`; the responder accepts it iff length is 25, type is 5, `sid`
  and tag match (constant time) (`core/pqpsk/pqpsk.go:136-139,154-157`).
- Ack = `0x06 ‖ sid ‖ t_ack`; the initiator accepts it under the same rules.

---

## 6. UDP framing ("SQ" frames) (normative)

### 6.1 Frame layout

Every message is split into fragments of at most **1100 payload bytes** (`fragPayload`) or,
**since v0.5.8** and only in the cases of §7.9, at most **1200** (`largeFragPayload`); each
fragment is one UDP datagram (`client/pq/frag.go:14-30`, `client/pq/pq.go:937-960`):

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | magic `0x53 0x51` (ASCII `SQ`) |
| 2 | 1 | frame version = `0x01` |
| 3 | 4 | message id: 4 random bytes, new for **every send of every message to every destination** |
| 7 | 1 | fragment index (0-based) |
| 8 | 1 | fragment count |
| 9 | ≤ S | payload: bytes `[index·S, min((index+1)·S, len))` of the message, `S` = 1100 or 1200 |

Fragment counts are therefore fixed per message type and cut:

| Message | Size | Cut at 1100: count, payloads, datagrams | Cut at 1200 (v0.5.8): count, payloads, datagrams |
|---|---|---|---|
| InitAuth | 2354 | 3: 1100, 1100, 154 → 1109, 1109, 163 | 2: 1200, 1154 → 1209, 1163 |
| Resp2 | 2201 | 3: 1100, 1100, 1 → 1109, 1109, 10 | 2: 1200, 1001 → 1209, 1010 |
| InitConf / Ack | 25 | 1: 25 → 34 | 1: 25 → 34 (the same) |
| bare Init2 | 2329 | 3: 1100, 1100, 129 → 1109, 1109, 138: up to v0.5.7 only; a v0.5.8 node neither sends nor accepts it (§6.2) | — |

A sender MUST cut at exactly one of the two sizes (a v0.5.8 receiver checks the count and that
no fragment of a multi-fragment message carries more than 1200 bytes; a v0.5.7 receiver takes
only the counts of the 1100 cut), MUST NOT use the 1200 cut except as §7.9 allows, and SHOULD
send fragments in index order. Nothing relies on IP fragmentation: the largest datagram is
1109 bytes of UDP payload at 1100, **1209** at 1200, which is a 1237-byte IPv4 or 1257-byte IPv6
packet and, by upstream's count, 1334 bytes through a relay (upstream commit 9210e82; relay
overhead in `07-relay-protocol.md`). Fragments are not acknowledged or retransmitted
individually: loss of any fragment loses the message, and recovery is by the state-machine
timers (§7).

### 6.2 Receiver / reassembly rules

(`client/pq/frag.go:79-199,243-265`; reader `client/pq/pq.go:972-1015`; relay `Inject`,
`client/pq/pq.go:931-935`)

1. Read with a 2048-byte buffer; normalize the source address (IPv4-mapped IPv6 → IPv4). A frame
   that came through a relay is handed in with the sending peer's virtual address (§6.3).
2. Drop unless `len ≥ 9`, bytes 0–2 are `53 51 01`, `1 ≤ count ≤ 3`, `index < count`, and
   (**new in v0.5.8**) the payload is not empty. Up to v0.5.7: `count ∈ {1, 3}`, so a v0.5.7
   receiver drops every fragment of a two-fragment message here.
3. If `index == 0`: drop unless the message type in byte 9 may come in `count` fragments
   (`countOK`): InitAuth (7) and Resp2 (4) in 3 or (**since v0.5.8**) 2, InitConf (5) and Ack
   (6) in 1. Any other type is invalid: the retired types 1 and 2 (§3.5) and, **changed in
   v0.5.8**, a bare Init2 (3), which up to v0.5.7 came in 3. v0.2.x clients have no type 7 and
   drop an InitAuth here.
4. If `count == 1`: the payload (bytes 9..end) is the complete message.
5. Otherwise (**new in v0.5.8**) drop a fragment whose payload exceeds 1200 bytes, and
   reassemble keyed by `(source address:port, message id)`:
   - Entries expire **10 s** after the first fragment (`reassemblyTTL`); expired entries are purged
     on each new fragment of a multi-fragment message.
   - **Changed in v0.5.8:** at most **8** in-progress reassemblies per *source*
     (`maxFragsPerSrc`) and **256** in total (`maxFrags`). A source is the sender's IPv4
     address, or its IPv6 /64, whatever the port; a frame that came through a relay counts
     against the peer's virtual address, whole (`sourceOf`, `client/pq/frag.go:79-93`). When a
     new key's source already has 8 entries, that source's oldest is evicted; otherwise, when
     the total is reached, the globally oldest is evicted. Up to v0.5.7 the limit was 4 per
     source address *and port*, so one host could hold the whole table from changing ports
     (upstream finding #98).
   - A fragment whose count differs from the entry's count, or that duplicates an index already
     received, is ignored.
   - When all fragments are present, concatenate in index order and drop unless the message's
     type may come in `count` fragments (step 3).
6. Pass the message to the handler (§7), with one bit (**new in v0.5.8**): whether it came in
   fewer fragments than the 1100 cut gives it (`add`, `client/pq/frag.go:95-101`), which §7.9
   uses. Exact length checks happen in the handler (2201 / 25 bytes; an InitAuth must be longer
   than 25 bytes and its inner message must be a valid 2329-byte Init2).

Upstream's vectors (`TestFragmentCountsAccepted`, `client/pq/frag_test.go:166-211`): an InitAuth
and a Resp2 are put together from either cut; neither is taken in one piece or in four
fragments of 700 bytes; an InitConf in one; fragments of 1500 bytes are refused; refused
messages leave at most 3 entries in assembly. `TestOneHostCannotFillReassembly`
(`client/pq/pq_test.go:384-465`): one host from 2000 ports, and one /64, hold at most 8.

### 6.3 Transports

- **Direct UDP:** from the PQ socket bound to `[::]:(wg_port + 1)`
  (`client/daemon/wiring.go:202`) to a peer's `(address of a usable endpoint of the peer, §7.2)
  : peer.pq_port` (`pqEndpoints`, `client/daemon/apply.go:107-126`); the node reports
  `pq_port = wg_port + 1` (`client/daemon/sync.go:159`). Replies go to the source address:port
  of the request.
- **Relay (`ChannelPQ` = 2):** each SQ frame is carried as the payload of one relay data frame on
  channel 2 (`core/relayproto/relayproto.go:73`; frame format in `07-relay-protocol.md`). Inside the
  v0.5.8 client a relayed peer's PQ address is the virtual address `fd73:7562:7370::<n>` port **2**
  (`client/relaynet/paths.go:77-86,249-263`); frames delivered by a relay on channel 2 from peer key
  `src` are injected as if received from that virtual address (`client/daemon/wiring.go:296-319`),
  so answers to them go back via the relay. The relay manager lets through only what current
  peers send (`07` §11.6). Sending to a virtual address uses the peer's current relay
  (`paths.RelayFor`, `client/daemon/wiring.go:328-337`, `client/relaynet/paths.go:909-914`:
  the best usable relay not passed over for that peer, `07` §11.4); if no relay is usable the
  frame is silently dropped, as it is when the relay's send queue is full (`07` §11.3). The
  virtual address never appears on the wire. The relay hop itself is authenticated (relayproto
  version 2, `07` §3), which v0.2.x relays and clients do not speak, so PQ messages can be
  relayed only between v0.3.0+ nodes through v0.3.0+ relays. **Changed in v0.5.8:** the
  relay address is the *last* of a peer's PQ addresses (up to v0.5.7 the first); the manager
  is told which addresses are relay paths (`SetIsRelay(relaynet.IsVirtual)`,
  `client/daemon/wiring.go:338-343`) and also learns a peer's relay address from what arrives
  through `Inject`; an attempt never goes to the relay alone while the peer has direct
  addresses (§7.8); and what is sent to one peer through a relay has budgets (§7.11).
- Both datapaths (kernel and userspace) use the same PQ socket and the same relay path; the PQ
  exchange is independent of the WireGuard socket.

A from-scratch client MUST accept SQ frames on its `pq_port` and on relay channel 2, and MUST
answer each request on the transport it arrived on (direct → same source address; relay → relay,
to the source peer key). An initiator sends the **same** InitAuth bytes over every path it tries
in one attempt (§7.4; the first attempt of a rotation has one path, §7.8); a v0.5.8 responder
answers each authenticated copy on its own path, once per source (§7.5), and **since v0.5.8** a
v0.5.8 initiator sends its InitConf down every path a Resp2 came by (§7.4).

---

## 7. Protocol engine (normative behavior of v0.5.8)

### 7.1 Constants

(`client/pq/pq.go:38-94`, `client/pq/auth.go:22-48`, `client/pq/frag.go:15-41`)

| Name | Value | Meaning |
|---|---|---|
| `Rotate` | 120 s | the designated initiator re-runs the exchange when the PSK is this old |
| `lateStart` | 8 s | **new in v0.5.8:** the other side starts the rotation when the PSK is `Rotate + lateStart` old (§7.3) |
| `RetryEvery` | 5 s | wait between attempts to one peer while at most `quickRetries` have been made since the peer last showed itself, and the unit the back-off doubles (§7.8) |
| `quickRetries` | 3 | attempts after which the wait starts to double (§7.8; v0.5.7) |
| `maxRetryEvery` | 5 min | the longest wait between two attempts to one peer (§7.8; v0.5.7) |
| `kickWait` | 1.5 s | **new in v0.5.8:** the wait after the last attempt when the peer was kicked (§7.10) |
| `answerWait` | 4 s | **new in v0.5.8:** how long an own attempt waits after the node accepted an Init of the peer's (§7.4) |
| `MaxPSKAge` | 10 min | PSK older than this without renewal → fail closed (random PSK) |
| `pendingTTL` | 10 s | initiator forgets a pending Init after this |
| `confirmTTL` | 10 s | responder forgets an unconfirmed Resp2, and a finished exchange's Ack; a copy of an accepted Init counts as a copy for this long (§7.5) |
| `confResend` | 1 s | initiator resends InitConf at this interval |
| `confTries` | 5 | total InitConf transmissions before giving up |
| `minInitInterval` | 1 s | responder processes at most one Init per peer per second (checked before ML-KEM) |
| `maxInitSkew` | 2 min | InitAuth `ts` must be within ±2 min of the responder's clock |
| `maxTargets` / `maxConfTargets` | 4 / 4 | addresses one attempt goes to / the InitConf goes to (§7.4, §7.8) |
| `maxCopies` / `maxUnlisted` | 8 / 2 | **new in v0.5.8:** sources one Init's copies are answered at, of which at most 2 not known as the peer's (§7.5) |
| `maxReAcks` / `maxOtherReAcks` | 8 / 2 | **new in v0.5.8:** resends of one Ack to where its InitConf came from (or a known address of the peer) / to anywhere else (§7.5) |
| `relayRespBurst`, `relayAckBurst`, `relayInitBurst`, `relayEvery` | 3, 3, 4, 10 s | **new in v0.5.8:** per peer, Resp2s / Acks / own Inits through a relay: that many, then one per 10 s (§7.11) |
| `trialsPerSource` / `trialBurst` | 4/s / 8 | **new in v0.5.8:** scans over every peer's `K_auth` per source (§7.11) |
| `trialsTotal` / `trialTotalBurst` | 32/s / 64 | **new in v0.5.8:** such scans in all |
| `maxTrialSources`, `maxKnownPerSource` | 1024, 8 | sources with a scan budget; peers remembered per address |
| `skewLogEvery` | 1 h | **new in v0.5.8:** how often one peer's wrong clock is logged (§7.5) |
| `reassemblyTTL`, `maxFragsPerSrc`, `maxFrags` | 10 s, 8, 256 | §6.2 (`maxFragsPerSrc` was 4 up to v0.5.7) |
| `fragPayload`, `largeFragPayload` | 1100, 1200 | §6.1, §7.9 |

**Removed in v0.5.8:** `initsPerSecond` (20 unauthenticated Inits per second in all), since no
unauthenticated Init is processed; and the 1 s tick. The manager sets one timer for the earliest
thing due (an attempt, a pending Init's end, an `awaiting` entry's end, an InitConf to resend, a
PSK reaching `MaxPSKAge`, a fail-closed install) and sets it again whenever a message, a map or
a kick changes that; with no peers it never wakes (`schedule`, `dueIn`,
`client/pq/pq.go:741-791`; upstream commit 87a9ff2). Every age is measured with
`wireguard.Elapsed`, the larger of the monotonic and the wall-clock difference, so it counts
time the host slept (`client/pq/pq.go:271-276`, `core/wireguard/noise.go:54-64`).

### 7.2 Peer set, addresses and peer versions

The PQ peer set is rebuilt with each NetMap (`client/daemon/apply.go:253-349,400`); it is empty
when the map is not live (lease over, the closed map) or the node is quarantined
(`client/daemon/apply.go:220`). A map peer with no address inside the mesh's ranges is no peer
(`client/daemon/apply.go:290-302`). Per peer:

- `WG` = `wg_pubkey`, `SPK` = `mlkem_static_pubkey` (resolved from `mlkem_static_sha256` where
  the map carries the hash, §1).
- `Endpoints` = `[e.addr : pq_port for e in usable endpoints] + [virtual relay PQ address]`
  (`pqEndpoints`, `client/daemon/apply.go:107-126`; no direct entries if `pq_port == 0`;
  duplicates dropped). "Usable endpoints" is the peer's `endpoints` from the map after the
  client's own filter (`usableEndpoints`; `04-netmap-and-policy.md` §12.5). **Changed in
  v0.5.8:** the relay address is last (up to v0.5.7 it was first), and the manager treats it as
  in §7.8. A peer this node may only answer comes, between two v0.5.8 nodes, with no endpoints,
  no `pq_port` and no `client_version` (`04-netmap-and-policy.md`); it has the relay address
  only, until its own messages show where it is (`client/daemon/apply.go:329-334`).
- **Init authentication: always (changed in v0.5.8).** `Peer.AuthInit` is no longer set by the
  daemon nor read by the manager (`client/pq/pq.go:101-106`): every Init a v0.5.8 node sends is
  an InitAuth, and every bare Init2 it receives is dropped (§6.2), whatever `client_version`
  the map shows. The daemon's `pqAuthInit` is gone.
- **Larger fragments (new in v0.5.8).** `LargeFragments` = the peer's `client_version` is a
  `vX.Y.Z` release at least `v0.5.8` (`peerSince`, `client/daemon/apply.go:94-105,336,347`;
  `release.ParseVersion` and `release.Compare`, `core/release/release.go:147-159,236-249`).
  A version that is empty (unknown, or a peer this node may only answer), `dev`, a git-describe
  build string such as `v0.5.8-3-gabc123-dirty`, or not `v`-prefixed gives `false`
  (`TestPeerSince`, `client/daemon/update_test.go:85-105`). What it decides is in §7.9.

This is all a v0.5.8 node derives from a peer's version:

| `client_version` in the map | v0.5.8 sends | v0.5.8 accepts | What comes of it |
|---|---|---|---|
| a release below `v0.2.0` | InitAuth | InitAuth | **no PSK**: such a client speaks only v1 (§3.5, §10.2) |
| `v0.2.0`, `v0.2.1` | InitAuth | InitAuth | **no PSK (changed in v0.5.8)**: they cannot read an InitAuth and send only bare Init2, which is dropped. v0.5.7 sent them plain Init2 and accepted theirs |
| a release from `v0.3.0` to `v0.5.7` | InitAuth, 1100 cut | InitAuth in either cut | the exchange |
| a release at least `v0.5.8` | InitAuth; the first Init of an exchange in the 1200 cut (§7.9) | InitAuth in either cut | the exchange |
| anything that is not `vX.Y.Z`: `""`, `dev`, a git-describe string, `0.1.0` | InitAuth, 1100 cut | InitAuth in either cut | the exchange, if the peer can read an InitAuth |

**What a v0.5.7 peer derives (for implementers of peers that meet v0.5.7 nodes).** A v0.5.7
node computes, per peer, `AuthInit = true` unless `client_version` is a `vX.Y.Z` release below
`v0.3.0` (`release.Compare`); with `AuthInit` it sends InitAuth and refuses bare Init2 (after
decrypting it, and counted against its 20/s budget for unauthenticated Inits); without, it sends
and accepts bare Init2, and accepts InitAuth too. It never sends or accepts the 1200 cut. The
v0.5.7 chapter, §7.2, has the full rule and its vectors.

- **Interop note (v0.5.8 ↔ v0.5.7):** both use InitAuth with each other whatever the maps show
  (a v0.5.8 node always; a v0.5.7 node because v0.5.8 is a release at least v0.3.0, or `""`
  while unknown). The 1100 cut is used both ways, except the first Init of an exchange from the
  v0.5.8 node when its map wrongly shows the v0.5.7 peer on v0.5.8 or later (a peer rolled back
  whose report the coordinator hasn't had yet): that Init is dropped and the retry, 5 s later,
  goes in the 1100 cut (§7.9). (Upstream checked a first exchange and a rotation against the
  v0.5.7 manager, either side designated, and a wrongly marked v0.5.7 peer: commit 1ef2671.)
- **Interop note (v0.5.8 ↔ v0.3.0 – v0.5.3):** call the v0.5.8 node A and the older node B. A
  always sends B InitAuth, and B accepts a valid InitAuth from any peer. If B's map shows A's
  version, B sends InitAuth too and either side can complete. While B's map shows A as `""`, B
  takes A for a v1 peer (§10.1): B's v1 Inits get no answer from A (§3.5), and B answers A's
  InitAuth unless B's own tie-break drops it. The exchange therefore completes at once when A is
  the designated initiator (§7.3); when B is, B holds a pending v1 Init of its own whenever an
  exchange is due (a new one every 5 s, each kept 10 s) and drops A's Init2 by its tie-break,
  so the exchange waits until B's map shows A's version. As with v0.5.4 – v0.5.7. (Derived from
  the code of both versions; not run.)
- **Interop note (v0.2.0 and v0.2.1 peers; changed in v0.5.8):** no exchange completes with a
  v0.5.8 node, whatever either map shows: the v0.5.8 node sends InitAuth, which a client before
  v0.3.0 cannot reassemble (type 7 fails its count check, §6.2), and drops the peer's bare
  Init2. Neither side ever has the other's PSK, so no WireGuard handshake between them
  completes. Upstream's mesh test runs a v0.2.0 client next to v0.5.8 nodes and requires
  exactly that: "enrolls and gets no PSK (unauthenticated Inits are not answered)"
  (`test/mesh/run.sh:30-35,370-381`). Up to v0.5.7 such a pair completed the exchange over
  plain Init2 while the newer node's map showed the old peer's version.
- **Interop note (clients before v0.2.0):** no exchange completes with them, whatever the map
  shows (§10.2).
- **Interop note (a compatible client's own version):** a from-scratch client MUST implement
  InitAuth: a peer on v0.5.8 or later offers it nothing else and refuses its bare Init2,
  whatever version it reports. A client that reports a `vX.Y.Z` release at least `v0.5.8` MUST
  also accept the 1200 cut (§7.9). Whatever it reports, v1 messages get it nothing from a peer
  on v0.5.5 or later (§3.5).

Effects in v0.5.8 (`client/pq/pq.go:1019-1045`, `client/pq/auth.go:234-308`):

| | v0.5.8, every peer | v0.5.7, `AuthInit` false / true (for comparison) |
|---|---|---|
| We initiate with | InitAuth wrapping Init2 | plain Init2 / InitAuth |
| We accept plain Init2 (type 3) from the peer | **no** (dropped in reassembly) | yes / no (dropped after decryption) |
| We accept InitAuth (type 7) from the peer | yes | yes / yes |
| Types 1 and 2 from the peer | dropped unread (§3.5) | dropped unread |

InitAuth is accepted from **every** peer in the set that has a `K_auth` (§3.4).

Peer-set updates keep per-peer state (`SetPeers`, `client/pq/pq.go:302-348`). If a peer's `SPK`
changes, its state is reset (no PSK, no pending/confirming/awaiting/acked), and the manager's
timer is set to fire at once, which installs a random PSK (fail closed) and, since v0.5.8,
drops the peer's WireGuard sessions (§7.6). Up to v0.5.7 the random PSK came on the next
1 s tick. If a peer's `Endpoints` list is not equal, element for element and in order, to the
one held for it, its retry counter `tries` is set to 0 (§7.8, since v0.5.7); the rest of its
state is kept. Removed peers are forgotten, counters included. Work done outside the manager's
lock (making an Init, answering one, checking a Resp2) is dropped if the peer left or its `SPK`
changed meanwhile (`client/pq/pq.go:906-913,1155-1160,1345-1350`; new in v0.5.8).

### 7.3 Who initiates (tie-break)

`designated(peer) = (bytes.Compare(WG_self, WG_peer) < 0)`: the node with the lexicographically
**lower** 32-byte WireGuard public key (unsigned bytewise comparison) is the designated initiator
(`client/pq/pq.go:561-563`).

An attempt to a peer is **due** at (`attemptIn`, `client/pq/pq.go:704-739`):

```
may_attempt = not confirming (InitConf outstanding)
              AND K_auth exists                                          # v0.5.8
              AND (Endpoints not empty OR lastDirect set OR viaRelay set)
due_psk     = now                       if no current PSK, or renew is set (§7.10)
            = pskAt + Rotate            if designated
            = pskAt + Rotate + lateStart (8 s)  otherwise                # v0.5.8
due_retry   = lastAttempt + (kickWait (1.5 s) if kicked else retryWait(tries))   # §7.8, §7.10
due         = max(due_psk, due_retry)
if an Init of the peer's was accepted less than answerWait (4 s) ago,
   and own_wins is false, and no awaiting entry is answerWait old or older:
    due     = max(due, lastInit + answerWait)                            # v0.5.8
```

So both sides initiate while they have no PSK. **Changed in v0.5.8:** both sides rotate. The
designated side starts the rotation when the PSK is 120 s old; the other side when it is 128 s
old, if no exchange completed meanwhile. Up to v0.5.7 only the designated side rotated, and the
other initiated again only after its PSK expired (fail closed) or was reset. Upstream's reason:
"Behind a NAT that forgets the PQ port's mapping in the two idle minutes its Init goes nowhere,
and the pair failed closed every ten minutes" (commit 4ae675e). The `answerWait` hold keeps a
node from starting an exchange of its own while the one the peer just started, which it is
answering, can still complete; without it the two would cross (commit 8a20e49;
`TestOwnExchangeWaitsForTheOneBeingAnswered`, `client/pq/review_test.go:453-495`).
`retryWait(tries)` is 5 s for the first attempts toward a peer and grows to 5 minutes while the
peer stays silent (§7.8).

**Crossing exchanges (changed in v0.5.4; extended in v0.5.8; normative).** Both sides can have
an exchange under way with each other at once: both initiate while they have no PSK, since
v0.5.8 both rotate, and either may start while it is still answering the other's. If both
completed, each end would install the two PSKs in the order it finished them and the ends could
be left established with different PSKs. The rule that prevents it: **the exchange of the
designated side (lower key) wins for as long as it is in flight.** For a node and one peer
define (`ownWins`, `client/pq/pq.go:565-570`):

```
in_flight = (pending exists) OR (confirming exists)
            # pending:    an Init was sent and is neither answered, replaced nor older than pendingTTL
            # confirming: the Resp2 was verified and the InitConf sent; no Ack yet, not yet given up
own_wins  = in_flight AND designated(peer)
```

A client MUST apply all three of these, with exactly these conditions:

1. **On a valid Init2** from the peer, inside an InitAuth (after every check of §7.5 up to the
   per-peer second): if `own_wins`, it is not answered: no Resp2 is sent and nothing is
   remembered. Otherwise answer it. The non-designated side therefore always answers, also
   while its own exchange is in flight (`client/pq/pq.go:1135-1143,1161-1171`). **New in
   v0.5.8:** a node that declines in this way sends its own pending Init (the same bytes, in
   the cut it was sent in), and, if it is `confirming`, its InitConf, to the source of the
   peer's Init, once per source per exchange and within the limits of §7.5 and §7.11
   (`crossed`, `client/pq/pq.go:1047-1068`): the peer's Init shows a path that works now (it
   may be the one the peer's NAT just opened), and the peer, which does not hold the lower key,
   answers it. The same applies to a copy of an Init the node accepted earlier (§7.5).
2. **On a valid InitConf** (it matches an Init this node answered and its tag verifies): the
   remembered answer (`awaiting[sid]`) is removed in either case. If `own_wins`, nothing else
   happens: **no PSK is installed and no Ack is sent**, and retransmissions of that InitConf
   find nothing and get nothing; this is the case of an Init the node answered before it
   started its own exchange. Otherwise the InitConf is accepted, and the node first discards
   **all** of its own unfinished exchange with that peer, the pending Init and the confirming
   state alike, so that a Resp2 or an Ack arriving later for it is ignored; then it installs
   the PSK and sends the Ack (`client/pq/pq.go:1256-1296`).
3. **On a valid Ack** (the node's own exchange completes): the node discards **every**
   `awaiting` entry it holds for that peer, so an InitConf arriving later for an Init it
   answered meanwhile is ignored (no install, no Ack); then it installs the PSK
   (`client/pq/pq.go:1391-1401`).

With these, in every interleaving in which the designated side's exchange stays in flight,
both ends finish on that exchange's PSK; the other side's exchange gets no Resp2 or no Ack,
and its InitConf retransmissions stop after `confTries`. When the designated side has nothing
in flight it answers like any responder, and the other side's exchange is the one both ends
install. Upstream's vectors are two interleavings in `client/pq/pq_test.go:648-711`:

- `TestCrossingExchangesAgree`: both initiate at once; the lower side receives the higher
  side's Resp2 and sends its InitConf; only then does the higher side's Init reach it (it is
  `confirming`, no longer `pending`). It sends no Resp2; the higher side accepts the lower
  side's InitConf and Acks. The test requires that no Resp2 was sent and that both ends are
  established with the same PSK.
- `TestLateOwnExchangeWins`: the lower side answers the higher side's Init while it has no
  exchange of its own; since v0.5.8 it waits `answerWait` before starting one. The higher
  side's InitConf reaches it while its own exchange is in flight and is declined (rule 2); the
  lower side's exchange completes. The test requires that both ends are established with the
  same PSK and that a late copy of the higher side's InitConf installs nothing.

v0.5.8 adds `TestLateStartCrossing` and `TestLateStartCrossingsEndWithOnePSK`
(`client/pq/paths_test.go:370-455`: crossings message by message, and under random loss, each
ending with one PSK) and `TestOtherSideWaitsForTheDesignatedOne` (`client/pq/paths_test.go:352-368`).

**Interop note (v0.5.3 and earlier):** there, rule 1 looked only at `pending` (an Init the
designated side received after its own Resp2 had been checked was answered), rule 2 accepted
every valid InitConf and discarded only the pending Init, and rule 3 did not exist. Two
exchanges could both complete, in a different order at each end: both ends established, with
different PSKs, and no traffic until the next rotation (upstream commit 29e0fd7). A node on
v0.5.4 or later applies the rules above toward any peer. Paired with an older node that holds the
**higher** key, that is enough: the older node always answers and never has its own Init
answered while the newer node's exchange is in flight. Paired with an older node that holds
the **lower** key, the older node can still answer an Init while it is `confirming`; the
newer node then keeps the lower side's PSK (rule 2), while the older node keeps whichever of
the two it finished last, so the ends still differ if the newer node's InitConf reaches the
older node after the Ack of the older node's own exchange. The designated side's next
rotation (`Rotate`, 120 s) repairs it. (The mixed-version outcomes are derived from the code
of both versions; upstream tests each release only against itself.)

**Interop note (v0.5.8 ↔ v0.5.7, who rotates):** with the v0.5.8 node designated, nothing
changes for the v0.5.7 peer: it never rotates and answers the v0.5.8 node's rotations. With the
v0.5.7 node designated, the v0.5.8 node starts a rotation at 128 s if the v0.5.7 node's has not
completed by then. The v0.5.7 node drops that Init while an exchange of its own is in flight
(rule 1) and, unlike v0.5.8, sends nothing back; since a v0.5.7 initiator replaces its pending
Init every 5 s and keeps it 10 s, it has one in flight for as long as its first four attempts
last, and the v0.5.8 node's late start helps only in the gaps of its later, backed-off attempts
or once its exchange is given up. When the v0.5.7 node's Inits do not reach the v0.5.8 node
(the NAT case above), such a pair still fails closed every 10 minutes, as two v0.5.7 nodes do.
(Derived from the code; upstream's statement is that "A v0.5.7 peer holding the lower key still
sends its rotations through whichever path answered last", `docs/spec.md` §10.)

### 7.4 Initiator state machine

Per peer state: `pending` (Init sent; with the bytes sent, `pendingMsg`, the sources it was sent
again to, `pendingTo`, and whether it went in the 1200 cut), `confirming` (InitConf
outstanding; with the verified Resp2, `confResp`, and the addresses the InitConf goes to,
`confTo`), `pskAt`, `lastAttempt`, `failedAt`, `tries` (§7.8), and since v0.5.8 `sinceOK`
(attempts since an exchange last completed), `kicked`, `renew` (§7.10), `lastDirect` (where the
peer last answered on a direct path), `viaRelay` (its relay address as learned from deliveries)
and `heard` (the direct source of the peer's last authenticated message since the last completed
exchange). v0.5.7's `lastFrom` is gone.

```
when the timer fires (at the earliest of what dueIn reports; no fixed tick since v0.5.8):
  for each peer with a pending fail-closed (its SPK changed):  install(random PSK, fail-closed)
  for each peer:
    if pskAt set and age(pskAt) ≥ MaxPSKAge:                   # fail closed
        pskAt = none; failedAt = now; log warning
        install(random PSK, rekey=false, fail-closed)          # v0.5.8: also drops WG sessions (§7.6)
    if pending and age(pendingAt) ≥ pendingTTL: wipe pending
    drop awaiting entries and acked entries 10 s old (§7.5)
    if confirming and age(confSent) ≥ 1 s:
        if confCount ≥ 5: wipe confirming                     # next attempt starts over
        else: resend InitConf to every address in confTo; confSent = now; confCount += 1
    if an attempt is due (§7.3):
        targets = targets(peer)                                 # §7.8, at most 4
        drop each relay target for which the peer's relay-Init budget is empty   # §7.11
        large = LargeFragments AND sinceOK == 0                 # §7.9
        lastAttempt = now; kicked = false; tries += 1; sinceOK += 1
        if targets is empty: nothing is sent in this attempt
        else:
            msg, p = Initiate2(...)
            msg = 0x07 ‖ u64be(now_ns) ‖ HMAC(K_auth, WG_self ‖ u64be(now_ns) ‖ msg)[:16] ‖ msg
            replace pending with p (old one wiped); pendingAt = now; pendingTo = none
            send msg to each target, cut at 1200 if large else 1100   # the same bytes to each
  set the timer for what is due next

on Resp2 (type 4):
    if some peer is confirming with this sid and msg is byte-identical to its confResp:
        # the same Resp2 by another path (v0.5.8)
        note the source (a copy, §7.8); if it may join confTo (§7.5 "admit", ≤ 4):
            confTo += source; send InitConf to source
        return
    find the peer whose pending has this sid, else ignore
    c = Finish2(pending, msg)        on error: ignore, keep pending
    pending = none
    confirming = c; confResp = msg; confTo = [source]; confSent = now; confCount = 1
    tries = 0                                                  # v0.5.7; again since v0.5.8 (§7.8)
    note the source (heard / viaRelay)
    send InitConf to source

on Ack (type 6) whose sid matches some peer's confirming and tag valid:
    confirming = none
    wipe and delete every awaiting[*] of that peer             # since v0.5.4, §7.3 rule 3
    note the source; completed: pskAt = now; failedAt = none; tries = sinceOK = 0;
        kicked = renew = false; lastDirect = heard; heard = none
    install(c.psk, rekey = true)
```

(`tick`, `client/pq/pq.go:807-926`; `handleResp`, `client/pq/pq.go:1299-1373`; `handleAck`,
`client/pq/pq.go:1375-1407`; `completed`, `client/pq/pq.go:667-678`)

- A responder may answer several copies of one Init (one per path, §7.5). The initiator uses the
  first valid Resp2 and moves to `confirming`. **Changed in v0.5.8:** a later copy of that same
  Resp2, by another path, makes the InitConf go there as well (to at most 4 addresses), and
  every InitConf resend goes to all of them; the exchange completes over whichever path carries
  the InitConf and the Ack. Up to v0.5.7 later copies were ignored and the InitConf went only to
  where the first Resp2 came from; a relay that was faster than the direct path and then dropped
  the InitConf held the exchange up (upstream finding #97).
- A new Init (new `sid`) replaces the pending one at the next attempt, and a pending Init is
  forgotten 10 s after it was sent (`pendingTTL`) in any case. The next attempt follows 5 s
  after each of the first three attempts made since the peer last showed itself; a responder's
  answer to one of those must arrive within ~5 s to be used. From the fourth attempt on the
  next one is at least 10 s away (§7.8), so the answer has the full 10 s.
- InitConf timing: sent at t₀, resent at ≈ t₀+1, +2, +3, +4 s (5 transmissions), abandoned at
  ≈ t₀+5 s. While `confirming`, no new Init is sent to that peer.
- A pending exchange is wiped outside the manager's lock and waits for a `Finish2` running on
  it (`core/pqpsk/pqpsk.go:172-186,341-348`); a Resp2 checked against an exchange wiped meanwhile
  is refused with `ErrSession` (new in v0.5.8; not visible on the wire).

### 7.5 Responder state machine

Per peer state: `awaiting[sid]` (Resp2 sent, waiting for InitConf), `acked[sid]` (finished
exchanges: the InitConf accepted, where it came from, the Ack, two resend counts), `lastInit`;
for InitAuth also `lastTS`, `lastMAC` (the last accepted InitAuth), `lastResp`/`lastRespAt`
(the Resp2 sent for it, and whether in the 1200 cut), `dupFrom` (sources of copies that arrived
before that Resp2 existed), `respTo` (sources that Resp2 went to) and `skewLogged`.

```
on InitAuth (type 7; assembled from 3 fragments, or since v0.5.8 from 2):
    require len(msg) > 25
    ts = u64be(msg[1:9]); mac = msg[9:25]; inner = msg[25:]
    src = the sender's source (§6.2: IPv4 address, IPv6 /64, or relay address)
    try the K_auth of the peers known at src (≤ 8)              # v0.5.8: map endpoints, lastDirect,
                                                                #   relay address; IPv6 also by /64
    if none matches:
        if the scan budget of src (4/s, burst 8) and the total (32/s, burst 64) allow:   # v0.5.8
            try every peer's K_auth
        else drop
    none matches → drop                          # HMAC per peer, constant-time compare
    P = the peer whose K_auth matched
    if |now − ts| > 2 min:
        if ts > P.lastTS and P's clock was not logged in the last hour: log a warning   # v0.5.8
        drop
    if ts == P.lastTS and mac == P.lastMAC and now − P.lastInit < 10 s:  → copy (below)
    if ts ≤ P.lastTS or now − P.lastInit < 1 s: drop                    # replay / rate limit
    P.lastTS, P.lastInit, P.lastMAC = ts, now, mac;  P.lastResp, P.dupFrom, P.respTo = none
    require inner[0] == 3 (Init2)               else drop
    P.tries = 0                                                 # §7.8 (before the tie-break)
    note the source (heard, or viaRelay if it came through a relay)
    if own_wins(P): crossed(P, source); drop                    # §7.3 rule 1
    resp, c = Respond2(inner, identity must be P)  on error: drop (logged at debug)
    if P left, or its SPK changed, meanwhile: drop
    if own_wins(P) now: crossed(P, source); drop
    if |P.awaiting| ≥ 4: evict one entry (arbitrary)
    P.awaiting[sid] = (c, now)
    P.lastResp, P.lastRespAt, P.respLarge = resp, now, (the Init came in 2 fragments)
    targets = [source] + P.dupFrom; P.dupFrom = none; P.respTo = targets
    send resp to each target (in the cut the Init came in) whose relay-Resp2 budget allows   # §7.11
                                                                # nothing installed yet

copy of the accepted InitAuth (same ts and mac, within 10 s of accepting it):
    note the source as a copy (§7.8)
    if own_wins(P): crossed(P, source); return                  # v0.5.8
    if P.lastResp is none:                                      # still being made
        if source may join P.dupFrom (admit, ≤ 8): P.dupFrom += source     # answered above
    elif now − P.lastRespAt < 10 s and source may join P.respTo (admit, ≤ 8):
        P.respTo += source; send P.lastResp to source, in its cut, if the relay budget allows
    (else nothing)

on InitConf (type 5, len 25):
    for every peer S:                                           # v0.5.8: every peer, not the first
        if S.awaiting[sid] exists and its tag verifies: match (S); stop
        if S.acked[sid] exists and msg is byte-identical to the InitConf accepted there:   # v0.5.8
            from where it came, or an address S is known at: up to 8 resends of the Ack
            from anywhere else: up to 2; through a relay also the re-Ack budget (§7.11)
            within these, and if no peer matches: resend that Ack to source (counted)
    no match → return
    delete awaiting[sid]
    if own_wins(peer): wipe; return                             # §7.3 rule 2: no install, no Ack
    wipe own pending and own confirming for that peer (lost the race)
    note the source; completed (as on an Ack, §7.4)
    drop acked entries 10 s old; acked[sid] = (msg, source, Ack, now)
    install(c.psk, rekey = false)
    send Ack to source, if it came directly or the relay-Ack budget allows   # §7.11

on a bare Init2 (type 3), type 1 or type 2: not reached; dropped in reassembly (§3.5, §6.2)
```

(`openInit`, `client/pq/auth.go:231-308`; `handle`, `client/pq/pq.go:1017-1045`; `crossed`,
`answerCopy`, `handleInit`, `client/pq/pq.go:1047-1205`; `handleInitConf`,
`client/pq/pq.go:1207-1297`.) `awaiting` and `acked` entries expire after 10 s; `acked`
entries are also dropped when the next exchange with the peer is acknowledged (v0.5.8: on a pair
that rotates on time nothing else comes due for the answering side, `client/pq/pq.go:499-507,1276-1278`).

**`admit` (new in v0.5.8; `client/pq/pq.go:577-607`).** Each list of addresses that one
message of an exchange goes to (an Init's Resp2: `respTo`, `dupFrom`; the InitConf: `confTo`;
an Init sent again: `pendingTo`) takes each address once. An address the peer is *known at*
(`listed`: one of its map `Endpoints`, its `lastDirect`, its `viaRelay`, or its `heard`) may
join while fewer than the list's maximum known addresses are in it (8; 4 for `confTo`); any
other address only while fewer than **2** others are. Upstream's reason: "A copy of a message
can be sent from anywhere by whoever saw it. While every place went to whichever source came
first, four copies from addresses that mean nothing used them up, and the copy that came by the
path that works drew no answer" (`TestCopiesFromElsewhereLeaveThePeersAddressesTheirPlace`,
`client/pq/review_test.go:125-167`).

Notes on InitAuth (normative where they affect the wire):

- The MAC check, the timestamp window and the replay rule run **before** any ML-KEM operation,
  so a junk, forged or replayed InitAuth costs HMACs and does not consume the peer's 1 Init/s
  allowance. Since v0.5.8 the HMACs are computed outside the manager's lock and bounded by the
  scan budget (§7.11).
- A responder MUST refuse an InitAuth whose `ts` is not newer than the last one it accepted from
  that peer, except an exact copy (same `ts` and `mac`) of the last accepted one, which it answers
  with the cached Resp2 on the copy's own path. Upstream commit 8262716: "Initiators send the same
  authenticated Init over every candidate path (relay and direct) … other copies of the Init just
  answered now get the same Resp2 on their own paths, with no new ML-KEM work". A copy that
  arrives while the first is still being processed is queued and answered when the Resp2 exists.
  If the first copy is dropped after acceptance (tie-break, decryption failure, identity
  mismatch) no Resp2 is cached and later copies get nothing. **Changed in v0.5.8:** a copy is a
  copy only within 10 s of accepting the original (up to v0.5.7: for as long as no newer Init
  came, which for a peer that never initiates is for ever; it was answered only within 10 s of
  the Resp2 either way), and each source is answered once, within `admit` (§7.5; upstream
  finding #79). Up to v0.5.7 every copy within 10 s was answered.
- Because `ts` must be within ±2 min of the responder's clock, **two v0.3.0+ peers whose clocks
  differ by more than 2 minutes cannot complete any exchange**. Their tunnel stays on the random
  placeholder PSK, or fails closed 10 min after the last good one. **New in v0.5.8:** the
  responder logs it, at warning level, once an hour per peer: "PQ exchange refused: the peer's
  clock and this node's are more than 2 minutes apart (or an old message was sent again); no PSK
  with this peer until the clocks agree", with `peer` and `peer_clock` (how far behind or ahead
  it is). An InitAuth whose `ts` is not newer than the last accepted one does not draw the line
  (a recorded message sent again says nothing about the peer's clock;
  `TestClockSkewIsReported`, `client/pq/harden_test.go:143-197`;
  `TestClockWarningIsNotDrawnByAReplay`, `client/pq/review_test.go:398-451`).
- `lastTS` is kept in memory only. After a responder restart an InitAuth captured within the
  previous 2 minutes is accepted once more; it produces a Resp2 but no PSK (the responder installs
  only after InitConf), so this is harmless.
- **InitConf across peers (changed in v0.5.8):** session ids travel in clear, so another peer
  can put one it saw into an `awaiting` entry of its own. Up to v0.5.7 the InitConf was checked
  only against the first peer found waiting on its `sid`, and a peer reusing an id made the right
  one miss; v0.5.8 tries every peer waiting on it (upstream finding #78;
  `TestInitConfFindsItsPeerAmongSameSessionIDs`, `client/pq/harden_test.go:270-309`).
- **Ack resends (changed in v0.5.8):** up to v0.5.7 a stored Ack was resent for any type-5
  message whose `sid` some peer had in `acked`, without a tag check and without limit. v0.5.8
  resends it only for a byte-identical copy of the InitConf it accepted, at most 8 times to where
  that InitConf came from or to an address the peer is known at, at most 2 times to anywhere
  else (upstream finding #79; `TestRetransmissionAnswersAreBounded`,
  `client/pq/harden_test.go:311-391`). An honest initiator sends 5 InitConfs per exchange.

### 7.6 PSK installation and lifetime

- `install(peer, psk, rekey)` is the daemon's `installPSK` (`client/daemon/daemon.go:584-628`),
  which records the PSK (so later maps re-apply the same value) and sets the WireGuard PSK of
  that peer (`05-datapath.md` §7.2). `rekey = true` only on the initiator (on the Ack): the
  userspace datapath then starts a WireGuard handshake immediately; the kernel datapath ignores
  it and uses the new PSK from the next handshake. **New in v0.5.8:** for a peer whose daemon
  the map showed starting over (§7.10) the handshake is asked for on either side, and on the
  kernel datapath the peer's sessions are dropped and one UDP datagram is sent to the peer's
  mesh address, port 9, so that WireGuard handshakes at once (`client/daemon/daemon.go:584-643`;
  `05-datapath.md` §7).
- Installs are sequenced per peer: each decision gets an increasing sequence number and is applied
  only if no newer decision was made meanwhile, so a stale fail-closed random PSK can never overwrite
  a fresh one (`client/pq/pq.go:1409-1442`).
- Before the first successful exchange the WireGuard PSK is a random placeholder
  (`pskFor`, `client/daemon/daemon.go:647-655`); **never zero**.
- Lifetime: the PSK stays installed until replaced. The designated side replaces it every
  ~120 s, plus transit, and about 5 s more when the rotation's first Init, which goes only to
  where the peer last answered directly, is lost (§7.8); since v0.5.8 the other side starts the
  rotation itself if none has completed when the PSK is 128 s old (§7.3). If no exchange
  succeeds for **10 min** after `pskAt`, a random PSK is installed (fail closed), logged at
  warning level ("PQ PSK expired without renewal; failing closed"), and `failedAt` is set
  (reported as `pq_failed` in `subspace status`) until an exchange succeeds
  (`client/pq/pq.go:839-843`). A changed static key fails closed at once (§7.2).
- **Fail closed ends the sessions (new in v0.5.8).** After installing a random PSK because the
  PSK reached `MaxPSKAge` or the peer's static key changed, the manager calls the daemon, which
  drops the peer's WireGuard sessions on either datapath (`SetOnFailClosed`,
  `client/pq/pq.go:373-383,1439-1441`; `client/daemon/wiring.go:344-353`;
  `client/datapath/datapath.go:74-81`). Up to v0.5.7 the sessions agreed under the old PSK ran
  on until they expired, up to 180 s (upstream finding #46). Seen from the peer: its transport
  packets to this node are no longer accepted, and its next handshake fails until a new
  exchange completes.
- Ages count time asleep (§7.1): a host that slept past `MaxPSKAge` fails closed at its first
  timer pass after waking, or at once when the daemon calls `KickAll` on the wake (§7.10).
- PSKs are not persisted; after a daemon restart every peer starts from a random placeholder.

### 7.7 Failure handling summary

| Event | Effect |
|---|---|
| Malformed / wrong-length message, bad frame, a fragment over 1200 bytes, an empty fragment | silently dropped |
| a bare Init2 (type 3) | dropped in reassembly (§6.2): no answer, no log line, no budget used. **Changed in v0.5.8**; up to v0.5.7 answered from a peer without `AuthInit` |
| message of type 1 or 2 (retired, §3.5) | dropped in reassembly, unread: no answer, no install, no log line |
| a message in 2 fragments sent to a v0.5.7 node | dropped there in reassembly (§7.9) |
| InitAuth: no peer's MAC matches, scan budget empty, `ts` not newer (replay), second within 1 s, inner type ≠ 3 | dropped before any ML-KEM work |
| InitAuth: `ts` outside ±2 min | dropped; a warning naming the peer, at most once an hour (v0.5.8) |
| Init with undecryptable identity, or whose identity is not the MAC's peer | dropped (`ErrDecrypt` / `ErrUnknownPeer`), logged at debug |
| copy of the last accepted InitAuth (other path, within 10 s) | cached Resp2 re-sent to the copy's source, once per source (§7.5) |
| Resp2 with unknown sid, bad confirm | ignored; pending kept until replaced/expired |
| the verified Resp2 again, from another path | the InitConf goes there too (≤ 4 addresses; v0.5.8) |
| InitConf with bad tag | ignored; a byte-identical copy of an accepted InitConf gets the stored Ack again, within the limits of §7.5 |
| Ack with bad tag / unknown sid | ignored |
| Init from the peer while this node is designated and its own exchange is in flight (§7.3) | not answered; since v0.5.8 the node's own Init or InitConf goes to the Init's source |
| InitConf for an answered Init while this node is designated and its own exchange is in flight | answer discarded; no install, no Ack |
| Resp2 or Ack for an exchange this node gave up when it accepted the peer's InitConf | ignored (no such `sid` any more) |
| InitConf for an Init answered before this node's own exchange completed | ignored (the answers were discarded on the Ack) |
| No Resp2 | new Init (new sid) after `retryWait(tries)`: 5 s after each of the first three attempts, then 10, 20, 40, 80, 160 s, then every 5 min (§7.8) |
| No Ack after 5 InitConfs | confirming dropped; next Init once 5 s have passed since the last one (the verified Resp2 set `tries` to 0) |
| Responder installed but Ack lost every time | PSK mismatch until the next exchange; the initiator retries about every 5 s while due (every verified Resp2 resets the back-off; since v0.5.8 to all addresses, since no exchange completed) |
| Peer silent: no Resp2 and no authenticated Init from it | attempts thin out to one per 5 min (§7.8); the first sign of the peer, a new address list for it in a map, a wake or network change (`KickAll`) or its WireGuard initiation (`Seen`) restores the 5 s spacing |
| Budgets exceeded (§7.11) | the message is not sent, or not processed, silently |
| clocks of two v0.3.0+ peers > 2 min apart | every InitAuth dropped; no PSK (fail closed) |
| No exchange for 10 min | random PSK (fail closed); since v0.5.8 the peer's WireGuard sessions are dropped |
| The PQ socket's reads keep failing | reads retried after 10 ms doubling to 1 s; after 8 in a row the daemon is told and starts the session over (`client/pq/pq.go:962-1015`; v0.5.8. Up to v0.5.7 retried at once, for ever) |

### 7.8 Retry back-off and where attempts go (new in v0.5.7; changed in v0.5.8)

(`retryWait`, `client/pq/pq.go:546-559`; `attemptIn`, `client/pq/pq.go:704-739`; `targets`,
`client/pq/pq.go:609-644`; the resets, `client/pq/pq.go:310-312,421-481,667-678,1128,1367`;
upstream commits a7579ad, 4ae675e, 8a20e49; `TestRetryBackoff`, `client/pq/pq_test.go:710-790`.)

Up to v0.5.6 an initiator made an attempt every `RetryEvery` = 5 s for as long as the exchange
was due (§7.3). Since v0.5.7 the attempts are spaced out. Per peer the initiator counts `tries`,
the attempts it has made since the peer last showed itself, and waits before the next one:

```
retryWait(tries) = 5 s                              if tries ≤ 3     # RetryEvery, quickRetries
                 = min(5 s · 2^(tries − 3), 5 min)  if tries > 3     # maxRetryEvery
```

An attempt is made when the exchange is due and `now − lastAttempt ≥ retryWait(tries)`
(`kickWait`, 1.5 s, instead after a kick, §7.10); making it adds 1 to `tries` (§7.4).

| Attempt since the last reset | `tries` after it | Wait before the next attempt |
|---|---|---|
| 1st, 2nd, 3rd | 1, 2, 3 | 5 s |
| 4th | 4 | 10 s |
| 5th | 5 | 20 s |
| 6th | 6 | 40 s |
| 7th | 7 | 80 s |
| 8th | 8 | 160 s |
| 9th and every later one | ≥ 9 | 5 min |

Counted from the first attempt, a peer that stays silent is therefore tried at about 0, 5, 10,
15, 25, 45, 85, 165 and 325 s and then every 300 s: 19 attempts in the first hour. Since v0.5.8
there is no tick, so an attempt is made when its time comes rather than up to 1 s later.
Upstream's vectors: `retryWait` gives 5 s for 0 and 3, 10 s for 4, 20 s for 5 and 5 min for 9
and 500; a silent peer gets between 10 and 30 Inits in a simulated hour, at most one more in the
two passes after it, and exactly one at once after a map changed its address list.

**What sets `tries` back to 0** (nothing else does):

1. A PSK is established with the peer, in either role: a valid Ack for the node's own
   exchange, or an InitConf the node accepts as responder (§7.4, §7.5).
2. A Resp2 from the peer verifies (`Finish2` succeeds), whether or not the Ack follows.
3. An **authenticated** Init from the peer passes the checks of §7.5 up to the inner type
   (MAC, timestamp window, replay rule, per-peer second, type 3). The reset comes before the
   tie-break of §7.3 rule 1 and before decryption, so an Init the node then declines to answer,
   or fails to decrypt, resets it too. A copy of an Init already accepted does not.
4. A map gives the peer an `Endpoints` list that differs from the one held (§7.2): there are
   new addresses to try.
5. (**New in v0.5.8**, §7.10.) `Kick`, `KickAll` or `Renew` for the peer; and `Seen`: the
   userspace WireGuard device accepted a valid handshake initiation from the peer. On the kernel
   datapath the daemon sees no initiations, so only 1–4 and the kicks apply there.

A changed `SPK`, a PSK that failed closed and the passing of time do not reset it. A peer that
leaves the map and comes back starts at 0, as does every peer after a daemon restart (the
counter is in memory). A reset does not by itself cause an attempt: the next one is made when
the exchange is due and 5 s (after a kick 1.5 s) have passed since the last attempt.

**Where an attempt goes (changed in v0.5.8).** The peer's addresses are split into direct ones
(`lastDirect`, then the map `Endpoints` that are not relay paths, deduplicated) and relay ones
(the `Endpoints` that are relay paths, then `viaRelay`; a relay path is a virtual address,
§6.3). Then (`targets`):

```
if sinceOK == 0 and a PSK is installed and lastDirect is known:
    targets = [lastDirect]                         # a rotation's first attempt: one Init, no relay
elif there is a relay address:
    targets = first ≤ 3 direct addresses + the first relay address
else:
    targets = first ≤ 4 direct addresses
```

`sinceOK` counts attempts since an exchange last completed, and only a completed exchange (or
none yet with a new peer) sets it to 0; `Renew` sets it to at least 1. `lastDirect` is set when
an exchange completes, to `heard`: the source of the last authenticated message of the peer's
(Init, Resp2, InitConf, Ack) that came on a direct path since the exchange before, or nothing if
none did. So the first Init of a rotation goes only to where the peer last answered directly,
and to every path at once when the last exchange needed the relay; a retry goes to every path,
the relay one of them and never the only one while the peer has direct addresses. A relay target
is left out when the peer's budget for own Inits through a relay is spent (§7.11); if that
leaves no target, nothing is sent, and the attempt still counts.

Up to v0.5.7 the first attempt of a rotation (`tries == 0`, a PSK installed) went to `lastFrom`
alone: the source of the peer's last verified Resp2, accepted InitConf or valid Ack, which could
be its relay address, and every verified Resp2 set `tries` back to 0. The relay address was the
first of the list and could be one of four targets or, for a peer with no direct addresses, the
only one. Upstream's account of the v0.5.7 hazard: "A relay that passed Init and Resp2 and
dropped InitConf or Ack kept a pair with a working direct path from agreeing until it failed
closed" (commit 4ae675e, finding #97; `TestRelayCannotKeepTheExchange`,
`TestRotationPrefersTheDirectPath`, `client/pq/paths_test.go:163-224`).

A copy of a message (another copy of an Init already accepted, or of the Resp2 already
verified) is noted only if it came from an address the peer is known at: it may change which of
those carries the peer's messages, but it never teaches a new one (`heardAt`,
`client/pq/pq.go:646-665`). A recorded Init sent again from an address of an attacker's choosing
used to become where the next rotation's only Init went (commit 8a20e49).

**What a peer sees (interop).** The schedule is the initiator's own business and is
*(informative)*: no message, size, key or responder rule depends on it, the requirement to
answer an Init on the path it arrived on (§6.3) is the same, and a from-scratch client MAY space
its retries otherwise, within what responders admit (one Init per peer per second, §7.1; through
a relay, §7.11). What follows from it for the other side:

- **A node that comes back starts the exchange itself.** A daemon that starts has no PSK for
  any peer (§7.6), so it initiates at once (§7.3), whichever side is designated; its
  authenticated Init resets the other side's counter (reset 3) and is answered, unless the
  other side's own exchange is in flight at that moment and wins (§7.3), which completes the
  exchange as well. Since v0.5.8 a node that can reach the restarted one also replaces the PSK
  at once when its map shows the restart (§7.10), which matters when the restarted node has no
  address for it.
- **After an outage both ends survived**, the designated side's next rotation attempt comes
  when its back-off allows: up to 5 minutes after the path returned, unless a wake, a network
  change or the peer's WireGuard initiation kicks it (§7.10). Since v0.5.8 the other side also
  starts one 8 s after the PSK was due, at its own back-off. The old PSK stays in use on both
  ends until it is 10 minutes old (`MaxPSKAge`).
- **An Init that is dropped costs more than it did up to v0.5.6.** A responder that leaves an
  initiator's Inits unanswered is asked again 5 s later only three times.
- **Mixed versions.** A node on v0.5.6 or earlier retries every 5 s without end. Each of its
  authenticated Inits that a v0.5.7 or v0.5.8 node admits resets that node's counter. Toward a
  v0.5.7 peer a v0.5.8 node sends only what v0.5.7 reads (§7.9). (Derived from the code;
  upstream tests v0.5.8 against itself and runs a v0.5.7 client and a v0.2.0 client in its
  mesh test, `test/mesh/run.sh:30-42`.)

### 7.9 Larger fragments (new in v0.5.8)

(`client/pq/frag.go:17-30,95-101,243-265`; `client/pq/pq.go:107-113,875-885,937-960`; upstream
commits 9210e82, 1ef2671; `TestFragmentSizes`, `TestRetryFallsBackToTheOldFragmentSize`,
`client/pq/frag_test.go:33-165`.)

Cut at 1100 bytes, an InitAuth and a Resp2 are three datagrams each, the Resp2's third carrying
one byte. Cut at 1200 they are two (§6.1): one datagram less each way per exchange, and through
a relay one frame less charged to the node's share (`07`). Since a v0.5.7 node drops anything but
three, the larger cut is used only where the receiver is known to take it:

- **On receipt**, a v0.5.8 node takes either cut from anyone (§6.2).
- **An Init** goes in the 1200 cut only when the peer is marked `LargeFragments` (its map
  `client_version` is a `vX.Y.Z` release at least v0.5.8, §7.2) **and** it is the first attempt
  since the last completed exchange (`sinceOK == 0`: the first attempt with a new peer, or the
  first attempt of a rotation). Every other attempt, a retry after the first, and the attempt
  `Renew` starts (§7.10), goes in the 1100 cut. A wrong mark (a peer rolled back to v0.5.7
  whose map entry still says v0.5.8) therefore costs that first Init, and the exchange completes
  on the retry 5 s later.
- **A Resp2** goes in the cut its Init came in: an Init in two fragments shows that its sender
  takes them, whatever this node's map says; an Init in three gets a Resp2 in three. Copies of
  the Resp2 for other paths use the same cut.
- **An Init sent again** to where the peer's Init came from (§7.3 rule 1) goes in the cut it was
  first sent in.
- **InitConf and Ack** are one fragment of 25 bytes either way.

So two v0.5.8 nodes whose maps show each other's version exchange two-fragment messages both
ways; when only one side knows, its own exchanges use two fragments both ways and the other
side's use three. A from-scratch client MUST accept both cuts if it reports a `vX.Y.Z` version
of at least v0.5.8 (v0.5.8 peers will send it the larger cut); it SHOULD accept both in any case,
and it MUST NOT send the larger cut to a peer that it does not know to take it. A peer
reporting a release below v0.5.8 (v0.5.7 Windows and Android clients among them) is sent only
the 1100 cut, except after a rollback as above.

Vector: §9.5.

### 7.10 Renew, Kick, Seen and sleep (new in v0.5.8)

(`client/pq/pq.go:409-481,528-544,793-805`; daemon: `client/daemon/apply.go:259,305-328,400-412`,
`client/daemon/netwatch.go:171-180`, `client/daemon/wiring.go:80-107`; upstream commits 87a9ff2,
23e0596; tests `client/pq/timing_test.go:199-357`, `client/pq/restart_test.go:21-114`.)

- **`Renew(peer)`**: replace the PSK now, however fresh it is and whichever side would rotate
  next. It marks the exchange due at once (`renew`), sets `tries` to 0, kicks (so the attempt
  keeps only 1.5 s from the last one) and sets `sinceOK` to at least 1, so the attempt goes to
  every address and in the 1100 cut. It ends when an exchange with the peer completes, whoever
  started it. The daemon calls it for every peer whose map entry shows that its daemon started
  over: its `instance` token changed from one non-empty value to another, or its
  `client_version` changed from one non-empty value to another (an update; a pre-v0.5.8 client
  sends no token). A token or version seen for the first time says nothing. Only peers this node
  may open connections to carry a token (`core/api/api.go:483-488`; `03-node-api.md`,
  `04-netmap-and-policy.md`). The restarted node has no PSK, may have no address for this node
  (a peer it may only answer comes without endpoints, §7.2), and would otherwise wait for this
  node's next rotation, up to two minutes. When the PSK of that exchange is installed, the
  daemon also starts the WireGuard handshake toward the peer (§7.6). A v0.5.7 node sends no
  token and does neither.
- **`KickAll()`**: for every peer, `tries = 0` and the next due exchange is made 1.5 s after the
  last attempt at the earliest. A fresh PSK is left alone: only exchanges that are due anyway
  start early. The daemon calls it when it notices a sleep (the wall clock ran 10 s or more ahead
  of the monotonic clock) or a change of the host's addresses or default route
  (`client/daemon/netwatch.go:152-180`). `Kick(peer)` does the same for one peer; the daemon does
  not call it in v0.5.8.
- **`Seen(peer)`**: the userspace WireGuard device accepted a valid handshake initiation from the
  peer. If `tries` is not 0 it is set to 0; otherwise the manager checks whether something is due
  for the peer sooner than its timer says (after a sleep), and acts on it. It cannot make attempts
  closer than `RetryEvery`.
- **`RotationDue(peer)`**: when the PSK is due for rotation (`pskAt + 120 s`; zero without a
  PSK). The userspace device asks it before its own timed rekey, and a session due for a rekey
  within 2 s of the rotation waits up to 3 s for the handshake the rotation brings
  (`05-datapath.md`). Asking also makes the manager look at the clock, as `Seen` does.
- **Sleep.** Ages count time asleep (§7.1); the manager's timer does not. A node that slept past
  a rotation or past `MaxPSKAge` acts on it at `KickAll`, at the next `Seen` or `RotationDue`,
  or when the timer set before the sleep runs down. Upstream's vectors: agreement within 10 s of
  waking after 11 minutes and after 2 hours, whichever side holds the lower key
  (`TestWakeFromSleep`, `client/pq/timing_test.go:199-238`).

What a peer sees: an InitAuth earlier than the schedule of §7.3 – §7.8 would send it, as from any
initiator; nothing new on the wire.

### 7.11 Limits on what others can make a node do (new in v0.5.8)

(`client/pq/auth.go:28-121,231-264`; `client/pq/pq.go:84-93,219-220,1103,1195,1213-1220,1243,1284`;
upstream commits 5441a35, 4ae675e, 8a20e49; tests `client/pq/harden_test.go:35-141`,
`client/pq/paths_test.go:258-327`, `client/pq/review_test.go:169-218`.)

- **Reassembly:** 8 messages in assembly per IPv4 address, IPv6 /64 or relay address; 256 in all
  (§6.2).
- **Finding an Init's sender.** An InitAuth carries no sender key in the clear, so the responder
  tries `K_auth` per peer. It first tries the peers it expects at the message's source (≤ 8 per
  source: their map `Endpoints`, `lastDirect` and relay address, matched whole and, for IPv6, by
  /64). Only if none matches does it scan every peer, and a scan needs a token from the source's
  bucket (4 per second, burst 8; at most 1024 sources tracked, quiet ones forgotten when the table
  is full) and from the global bucket (32 per second, burst 64). Without one the InitAuth is
  dropped unread. Consequence for a peer: an InitAuth from an address the responder does not know
  the peer at is answered only while scans are available, which under a flood of forged Inits
  may not be the case; an InitAuth from a map endpoint, from the address the peer last answered
  from directly, or through the relay is always tried against that peer.
- **Through a relay, per peer** (token buckets refilled at one per 10 s): Resp2s and their
  copies, burst 3; first Acks, burst 3; Acks resent, burst 3, counted apart; own Inits,
  including Inits sent again by §7.3 rule 1, burst 4. A message the budget does not cover is not
  sent (the exchange then completes over another path or at a later attempt; a responder that
  accepted an InitConf installs its PSK even if the Ack is not sent). Direct paths have no such
  budget. Upstream's reason: what goes through a relay is charged to the node's share of the
  relay's daily cap, and "a peer could draw a response a second" (finding #101). An honest pair
  needs one of each per rotation.
- **Copies and resends:** a copy of an accepted Init is answered once per source, at up to 8
  sources of which up to 2 not known as the peer's; an Ack is resent at most 8 + 2 times
  (§7.5).
- The 20/s budget for unauthenticated Inits is gone with them (§7.1).

---

## 8. Requirements for a from-scratch implementation (normative)

A client interoperating with v0.5.8 peers (and with v0.5.7 peers, which Windows and Android
clients built from the v0.5.7 contract still are):

1. MUST implement §3–§6 bit-exactly (message layouts, KDF labels, transcript, InitAuth key and MAC,
   framing, fragment counts).
2. MUST listen for SQ frames on UDP `pq_port` (report it in sync; v0.5.8 peers send to
   `endpoint address : pq_port`) and accept/answer them over relay channel 2.
3. MUST, as responder to an Init2, install the PSK only after a valid InitConf, and answer it with
   the Ack; SHOULD re-send the same Ack for a retransmitted copy of that InitConf for ≥ 10 s
   (v0.5.8: up to 8 times).
4. MUST, as initiator, send InitConf after a valid Resp2 and resend it until an Ack arrives
   (v0.5.8: every 1 s, 5 times in all, to every path the Resp2 came by), and install the PSK on
   the Ack.
5. MUST follow the three rules of §7.3 for crossing exchanges, with their exact conditions: the
   side with the lower WireGuard key answers neither an Init2 nor an InitConf of the peer from
   the moment it sends its own Init until its own exchange completes or is given up; a side that
   accepts an InitConf discards its own unfinished exchange, whether its Init is pending or its
   InitConf is outstanding; a side that accepts an Ack discards the Inits it answered meanwhile;
   the higher-key side answers the lower-key side's Init even while its own exchange is in
   flight. Otherwise both ends can be established with different PSKs. The lower-key side SHOULD
   send its own Init again to where a declined Init came from (v0.5.8 does).
6. MUST NOT use a zero PSK; SHOULD fail closed after 10 min without renewal, and SHOULD then end
   the peer's WireGuard sessions (v0.5.8 does).
7. SHOULD initiate when it has no PSK, and (if designated) every 120 s; SHOULD also start a
   rotation when it is not designated and none has completed 8 s after it was due (v0.5.8 does;
   a v0.5.7 peer will answer it unless its own exchange is in flight). MUST answer within ~5 s,
   because an initiator replaces its pending Init 5 s after each of its first three attempts
   toward a peer (§7.4).
8. MUST NOT speak the v1 exchange with any peer (**changed in v0.5.5**, §3.5): it MUST NOT send
   a message of type 1 or 2, MUST NOT answer a type 1 message, and MUST NOT install or change a
   PSK because of either. With a peer that speaks only v1 (clients before v0.2.0) it therefore
   has no PSK (§10.2).
9. MUST wrap its Init2 in InitAuth (§3.4) toward every peer, with `ts` from a clock within
   2 minutes of the peer's, and MUST send the same bytes on every path of one attempt. (Toward a
   peer a v0.5.7 map shows on a release below v0.3.0 a v0.5.7 node still sends plain Init2; a
   v0.5.8 node never does, **changed in v0.5.8**.)
10. MUST accept a valid InitAuth from any peer (§7.5 rules: ±2 min, strictly newer `ts` per peer,
    inner Init2 whose identity matches the MAC's peer); SHOULD refuse a bare Init2 from every
    peer (v0.5.8 does; a v0.5.8 peer never sends one); SHOULD answer copies of an accepted
    InitAuth arriving on other paths with the same Resp2 (v0.5.8 does, once per source).
11. SHOULD apply comparable DoS limits (per-peer 1 Init/s, bounded reassembly per address or
    /64, a budget for trial MACs, bounded resends, budgets for what goes through a relay, §7.11).
12. SHOULD NOT wait for a peer to start the exchange when it has no PSK with that peer (after a
    start, or after its PSK failed closed): a peer on v0.5.7 or later that saw no sign of this
    client for a few minutes tries it only once every 5 minutes (§7.8), and this client's own
    authenticated Init is what ends that. It MAY space its own retries toward a silent peer as it
    likes. A v0.5.8 peer that can open connections to this client also re-keys at once when its
    map shows this client's `instance` token or `client_version` change (§7.10), but only if
    this client sends a token or its version changed.
13. (**New in v0.5.8.**) MUST cut every message at 1100 bytes toward a peer not known to take
    1200 (§7.9); MUST accept both cuts if it reports a release of at least v0.5.8; SHOULD answer
    a Resp2 in the cut its Init came in.

---

## 9. Test vector

A fully deterministic vector cannot be produced with the snapshot's API alone (it draws `sid`,
the ephemeral key and every encapsulation randomness from `crypto/rand`). It was produced instead
by an **independent re-implementation** of §3–§5 using Go 1.27's derandomized
`crypto/mlkem/mlkemtest.Encapsulate768(ek, m)`, and that re-implementation was cross-checked
against the unmodified snapshot code (`core/pqpsk` and `client/pq`, imported read-only):

- re-implemented initiator ↔ real `Respond2`: same PSK, `confirm` matches, real `CheckInitConf`
  accepts our InitConf, real `Ack()` equals ours;
- real `Initiate2` ↔ re-implemented responder: real `Finish2` accepts our Resp2, same PSK, real
  `CheckAck` accepts our Ack;
- the deterministic Init2 below is accepted by the real `Respond2`, which recovers `WG_I`;
- the retired types (§3.5): the real `Respond2` refuses as malformed a well-formed v1 Init (the
  layout of §3.1 with type byte 1, sealed with that byte in the associated data, as releases up
  to v0.5.4 built it); `SessionOf` and `Finish2` refuse a valid Resp2 whose type byte was set to
  2, and the pending exchange then still accepts the unmodified Resp2;
- a live `client/pq` responder (the snapshot's `pq.New` on 127.0.0.1, `SetIdentity(wg_sk_R)`,
  peer I without `AuthInit`, the flag v0.5.7 used for a peer on a release below v0.3.0) answers
  nothing and installs nothing for that v1 Init, and (**new for v0.5.8**) for a bare Init2 cut
  at 1100 and at 1200; it then answers an InitAuth from the same address, Acks our InitConf and
  installs the PSK;
- InitAuth (§9.4): both sides derive the same `K_auth`, and a live `client/pq` responder answers
  our independently sealed InitAuth (current clock, three fragments) with a Resp2 in three
  fragments that the real `Finish2` accepts, answers a second copy from another source address
  with the byte-identical Resp2, accepts our InitConf, Acks, and installs the same PSK; it
  answers nothing to the bare Init2, to an InitAuth with one MAC bit flipped, or to one
  timestamped 3 minutes ago;
- the larger fragments (§9.5, **new for v0.5.8**): a live responder with no mark for the peer
  answers nothing to an InitAuth cut into four fragments of 700 bytes, answers an InitAuth cut
  at 1200 (two fragments) with a Resp2 in two fragments, answers our InitConf with an Ack in one
  fragment, and installs the PSK.

The generator is in [`vectors/pqpsk/`](vectors/pqpsk/) (`go run .` with the `replace` in its
`go.mod` pointing at upstream commit `f90ed2f`); its full output is
[`expected-output.txt`](vectors/pqpsk/expected-output.txt). **The vectors of §9.1 – §9.4 are
unchanged:** every line the v0.5.7 file had is in the v0.5.8 file, byte for byte and in the same
order. **v0.5.8 changes the generator and adds one block.** The v0.5.7 `main.go` fails against
v0.5.8's source, because its live check expected a responder to answer a plain Init2 from a peer
without `AuthInit`; `main.go` now expects silence there and completes the exchange with an
InitAuth instead, checks the fragment count of the live Resp2, adds the live check of the larger
fragments, and prints the frames of §9.5 as a block `=== large fragments (1200, v0.5.8)` before
the final line. The output is the same on every run.

Up to v0.5.4 the generator called upstream's v1 API (`Initiate`, `Respond`, `Finish`), which no
longer exists; since v0.5.5 it produces no v1 vector (the last one is §9.3 of the
[v0.5.4 chapter](../v0.5.4/06-pq-psk.md)). The block of §9.2 is still headed `=== v2` in the
file, and the two full messages of §9.3 are also identical to the v0.2.1 vector. The inputs
below are complete, so any implementation can reproduce the vector without the generator.


### 9.1 Inputs

`seq(start, n)` = the `n` bytes `start, start+1, …` (mod 256).

| Input | Value |
|---|---|
| WireGuard private key I | `seq(0x10, 32)` = `101112…2f` |
| WireGuard private key R | `seq(0x30, 32)` = `303132…4f` |
| `WG_I` | `d89e3bad79437dbed9f843418304f460ff05c7fe81fe4a9577a804cb9367ff66` |
| `WG_R` | `34e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e5847` |
| static ML-KEM seed I (`d‖z`) | `seq(0x40, 64)` = `4041…7f` |
| static ML-KEM seed R | `seq(0x80, 64)` = `8081…bf` |
| ephemeral ML-KEM seed I | `seq(0xc0, 64)` = `c0c1…ff` |
| `sid` | `a0a1a2a3a4a5a6a7` |
| `m` for `Encaps(SPK_R)` → `ct_R` | `seq(0x01, 32)` = `0102…20` |
| `m` for `Encaps(epk_I)` → `ct_E` | `seq(0x21, 32)` = `2122…40` |
| `m` for `Encaps(SPK_I)` → `ct_I` | `seq(0x41, 32)` = `4142…60` |
| SQ message id (framing example) | `deadbeef` |
| InitAuth `ts` (§9.4) | 2026-11-21T00:00:00Z = 1795219200·10⁹ ns = `18e9e659d5f60000` |

SHA-256 of derived public keys: `SPK_I` `9af96e00098351ae9c790abe15d80d96e294dbca80f99039d9320f3152e5cdbf`,
`SPK_R` `47922d0734559ff7695d5ae2e2d63837cd51a2c1ebc67b6f8ba2843252c030c6`,
`epk_I` `dd9258e2fa3fd8fdbbdd0b17bd56e201ee9d6b890eb0479ad30a14207543893f`.

(In this vector `WG_I > WG_R`, i.e. I is *not* the designated initiator; the cryptography does not
depend on that.)

### 9.2 Outputs

| Value | Hex |
|---|---|
| `ss_R` | `273a8ad884c14e34f58581e6acb2ed2f0cb7537f442828fcec311739207b97b0` |
| `ss_E` | `8df1a910589c1136736a01df047e777ef888f8bde654d8059aed11c43aa75a1d` |
| `ss_I` | `ec089d74e61ebc1d91448d13f096dd7ad35a3848b0260a9e57941035a4081d57` |
| `K_id` | `19126a8b7dd1d3ff2f341b7601f83cc4a5f301a0d87bd754b39366f1c67618e7` |
| `id_ct` (Init2 bytes 2281..2329) | `305b85e14c257e13565243b1c691ad2f62a886181873432295fd1340fb534657f994d6dc8b3d509a849f463df6544544` |
| SHA-256(Init2) | `a98fc19b70fe3abd3fd08d2d5a828c101e7671f693f65b212c34f00db1dd1482` |
| SHA-256(`ct_E`) | `0bccc823b9d3cc0cd3509c69f20d7677e5d83a2d8b2600a5a70b0c8b4bd76740` |
| SHA-256(`ct_I`) | `24813abf207df910b0bf3d00b9ac289c8399c677934c65fedbda2bbdf11fdf5f` |
| SHA-256(Resp2) | `c991be0f78ecd4e4af3db359fb50a29a6d61878eb400e1354a6937167863cf08` |
| `th` | `21ebea94266f0544e50449c174fe58eedbcbcc28ad977b06b62cd17bc9a21e43` |
| `okm` | `2981b57c200ddfc4c293abae4064456dafde71379ac6a8dd634d54928601519237494ceb6c718d3655ff4ae70e59fe220f5facdc4a6e38eeaed535142f87192a` |
| **`psk`** | `2981b57c200ddfc4c293abae4064456dafde71379ac6a8dd634d549286015192` |
| `confirm` | `e52c92561dd592b37fd1ff924dd8d48a` |
| InitConf | `05a0a1a2a3a4a5a6a7bd744cb1d017e0afb628301a42c57fab` |
| Ack | `06a0a1a2a3a4a5a6a74ed72aebf18791f4e2e54ed1ef154a7c` |

SQ frames of Init2 with message id `deadbeef` (first 12 bytes each): `535101deadbeef000303a0a1…`
(1109 B), `535101deadbeef0103508211…` (1109 B), `535101deadbeef0203e06a31…` (138 B). Resp2:
`535101deadbeef000304a0a1…` (1109 B), `535101deadbeef0103266671…` (1109 B),
`535101deadbeef02038a` (10 B: header + the final byte `8a` of `confirm`).

### 9.3 Full messages

<details><summary>Init2 (2329 bytes, hex)</summary>

```
03a0a1a2a3a4a5a6a7ad0c2c13b5b83d429e29973646ab59de442a43874820552eed3127a4a4bb54394aede9a036ba3a6c383560d53a41b62a199cc6f65bbca3
1870d7e9bda4371ebe3abd27a6933698cdd0e663cd67c2d033b0c76cce958c2229e75fc9a6026ff63de5eca0d369354325c4e2579dbf925216d085a16682cce2
40772b42117a5b4017462624332d60cfb47290a784bc8bb696963998cd7cb4da378f7adb529f86076b008937518258b8435179293f52511ba77ea57912dad5a3
dbe4ce0e7218a5e2a7a8b17c055c938fc0a4423718c3ba3444545024b13235f772be7bb2a2ccba58525d78c70b2970550acc19d9a854d6533a45f23d546782a7
d8b82c0b9f8fa06f06aa510f7aa293869124a22510dca564582048040b2399739859c8064b2ea6d95974f9171408a22131647e809b73529ed3dc26c1c36bad48
41da32a2986b2dd788582dda82af69747eda4edcd862fda988281422b7f477df093706c2b72c64211d678974aa10ad7537be1972a10a68b904207a2a93f14653
c5405585a5a4e55b2651155cbda530c544ac78ac5abd5882ff621e17d47f84801d3cb98d0565a63a119e166c0131a0957e89822ac10971276bdbd2cb38391fdb
571b4f60c619865a8e907092782adc74308d1a65b8377f607237a8cc565830724b96a565c079b6b0a682c812ff7b7530f43e51bc0a74db2962a47865f498e235
b8384b568b145a70863c76482e23a69ee7511bd7ca3b6b98b667c58ba5b2c8b1c899ca29042edb5a592491ed2314890976d41a383ec288a8a82ce6369de03742
8228260ab220c5313694555d1e481744a8b5cb191832b397271a5b120373f36a7d11f2c61c39204a92c8073b787be6340a0311e8745eba1c89e2212674a61600
6852aeeca75e4b05a5c4cc7d15889fa074d817259e224ca2a6558f87251b6aba169255e6c8012d209f84327177f4602fea406a907c32b34153fb2fbaa96eda97
a1c9718cca4544dce7a571a22b0e0a2ac7a946b8414a93409e2ae20bcdc971dde97e0b7784d874c1e3536532c0c3a944a8cf08ce6876850f2042202a2a4e6421
5a36b3bb228374fc2051520afe84844a12ca9452c09bc3aadbb238b82acde505387ba2ac02a78922c99da74a5f5e7abf860ca6d0d0744a462555175b3fd92470
491c7732b2406a00052b5cd780a4f8336e3fd955705ba5e880105571b149159bac7c036bf24b7c14916645262c4b3050169ab7624679bba6f6cb2c6c5cc707f7
28583b5ab0a9726d03977ee30e26219b06f96c71409ff2087cfe722f8b861ba81a4a340b27556772b79152dce840bb9bbb7f669355c4164e8878c4e3518c6097
e71cc2717b4f9730621e43bd7961316a3bbe9b037edf608855e42482b149c61c42a3b3c1f6fa47434bb3bf016e86f73984b8a2161ca41ca809a1626a7ee3c02c
dbbd96dab70e02115092800aa84940392f3de9512c19ba91eb78c4f8c2a1010dd9914b7e7c6a989728e7da84d9f62f4d115df7e0ad0c81c0d55b47f67c1fc658
be735b8e0804727bec10b594508211cbc8f8767db36abff7a5ba755c55708ba9972630ab35efc37cd0d09b85c9633bf2a284f6530c699b6a1c3c4ea2828be3a4
f912ba909a456291c756dafcebd1211c307d7f2b2f95108b1462c678eddd1ec8cf156a06da3643b70684d20cabc8fc9583c333b5f5070784fc3200c8e0f3c269
fd4b0367ca188722ef86b8be071452208dd8999d3bab2c5a7d9394b690f6ad39e577e7fc7335ff6bc57536b414972f0e392d07d405d8f4fd2ec481edbaaf8ab8
00c5f077219cbca3587b8bebeb185d60d2028488500fd0de1373cd5a9293aac1a28bf6eee1c592895c5147a6679e372f10eaf5689ae49b365ff29256f23c6472
1950f9dce665e5571e223d93d1313139fb9bc93ad65812bf51c020dc35afe03a011c3e5d9cb5b2dcf3ba0d9a002af8d2c86b2f8545bc82b9a1819c53105b53d0
ffe5387b0e12b433814fd550f21f38fd85e8df8f623cfbbf4d8594491446ceb4c52cb22fabf37ba445eb5c9fb1dc73078cde743b095ff5526c969c257796d7b2
38df31f313338451de0c9e6f6f29d0d5fbc911d6bc57971d04d89c65e850acd831cd65831c2645eb1ba91c5ed55b344150e9b00e7128d48dce40a286e46b1a46
92145ffcef3efdf147d21da897ccb52c94969e1cf21c81fc5b0f584787e28280d570523feeb251e7c311d3337a53c478e620e3ef042cb452a51a50beac8cf531
4874dfec7d3183a9d729f01b1d0dd813bb6ed5d5a0ad787c217af1b67f6e8cc99a05f56c00756238556fcfd53e8d4d14dccf02a7a7e3575b60968560df7d8170
abb23c9edef266ec7174ffaa565c81fde79ac21b8aff71ed4dc0580175707f39f19a3832a8f89fa8ecabde0e1d3a33d0dc03300b5e36bcd64e3d31a69c4bd726
9a026533f7e2e475ca76eac6bc1db9fc3853149b43527835694450e9931e53703889b7b71db4c9c013568d94074cd6d991ca5b8ee82b863ee00bddba78b06673
c18da4fd3f34e85860601362ffa3ae0aad2b875d98264cc23b80e8e6ddc5cf0d7213bd9e59163576f42615dfcb5eff96254fa28ef1c7f57ef51bdb8d3273281d
07316dab84a5046d1922976145aa612e96dd54e83e1d26237eaa5e0e6cda03aeb78edb535407972b18ccc88861dc52103005a7746e2e5fe12db7d72794612e1c
aab25bbf37a59e487dd58263823a0a932b81811ccd9c561da3b9dc9dfcbec0d71af01239b403cb41e572fd2d4d9bde83864ee6e90a6f667c784d0a24de43b364
e7dd4c55f5d07f0343557e83a5ebc788efc677ecdc1182048e27bb3f4d2ff62b453bec24d0d8cc1f886c160c47c91ff20187a0be41539f5a4a6137cb3a5e10e4
cdc87864dfeba11cdea198edad560d8b4628ab6fdc346477a2654c135e07f89e8be3fa70167099175770a7c0dcfe4cd10b08be694041a7024d2fc9c0f52118ba
0f65d898d8d1677047c110f07fae63f083bf1442b3da478237d0780c5623bda483b4a6405cb7c81232c1756a9d27a351aae15b7f79ff3e7cd6f0cee46bd9c534
f4822e50c418cacdd597191bbcb27d071fa15cf89d6bf0b6e06a31a6674bba3bd54d0ddc1fe2e2c825594eba0139c92473a3f34262aa74bb189e64720cf16c66
5340223e1dea4d26fd789fc8007fd4afee1527cbd2bbc0f281b5c7d86c6eee638f895e5ce522b31125305b85e14c257e13565243b1c691ad2f62a88618187343
2295fd1340fb534657f994d6dc8b3d509a849f463df6544544
```
</details>

<details><summary>Resp2 (2201 bytes, hex)</summary>

```
04a0a1a2a3a4a5a6a7c335e95a133455320d0a0b79cadfacded8defb683c55acc81afddd45e8693d24836c70acd12854ab5d39ac7ab0bb8aff2e7075ce6df814
db3c19a869529b7a8a3a6275e38238707afcb3936d3221c0d93ed1689bf5b87d1ad423ba88b5761759acbd4bf4ebfc7a310b4e2923bd1b197fcad7eda8eaf2f2
61e75990368ef777fef13e4b7b0ed5843fbda1e11be8f9d00209acd7c925934dc3c1bf86292d7889c75b35400875f518ee318fc26cee56cff59037957f8b5405
c4d8953c685b6fd6ba39754c76b419429984fed975a3e1f053f47e3654a8264b764c6e3ae42e4ed0640d05e195b16978b523f2787ccd49ff2a080c02f55ca02e
ac25944510fdf0ea89a0fbe939f7a32ac8a2b2e06cc23a2b48cf393b8003d99bde08724658392ca31195e5edb1e725cf3a1a1032b43853581da1b2d709077854
5a1ed59e437594545fdeef81b9c90c9a6f2377043d8c0ce59bd029f8dbb22484c0f2c9d6b96dd903389595a8e67ac216339b5f3bc1008c9dc64a1aa2b665f9f7
7cc012d461191b6fa18c03cc94eba778650be5ca612ac2d17cb14269375667dcdcef1bae03d2c7c046381e93f882ff27f1013758ed59fec164d9cce478b383ec
0877ba4398d9d617efbd637b74865d3331e1ff1585de3e6c679fbd7801421cbd834a8517ad168e95f1e4b6c550a1073645c9cbaeb27234ac52ac8c5b9fd2a749
5583ce5417907bdc957612e9430444851a17f743a00063db4ba2edcc0d8b3ad85c273b138b082201ced7885d11e0fb6fcb6866ff5bd7db284943e33666d2a74a
6b6523c9a16279f60a0f998cd53772d3f73338c40526d4054cda699e6c3fd2d72a435bcd9c09f77b10873d5c1fd17c4a4af6d8ae69e9ed9c6e1d9c27a147b1e4
1b62715082d7443799a49c6dfa27a5ef0a57987202fe0b9abb8e83cd90a0a5dcc7343f85bd3f79fdbee0f1c5509e04ca2513a51f8c557f3e0a61e3b4a23159b8
dcfa6caa94bb1153a64d448f9b51876f56c9f47c1464d4306a9e3023cc7f848ee41d03bdbc6fc40428862737998c8dcd47731832ba4fc66185134e0a51588ce3
cc0088040b14a20c2a6977bafbebef726ce6f8e0c58a3bb7f2c075d784e7c0a305294067f53dc90a29516adcd6f1e42063282f6affb54bd22dd5d39654ee9a98
4a356059535717872fc17ffd0400fc4352c8c505a890a72bc0ed0d9771061d9e7ad4eec50dbbab6edd13fbb1bcb0ff842bef5343b7b6f84d80e24514144b22fa
8ca4f2aa00a07df3fe0e6b731471bb0039aae5d0ed4f4960261fb017917b86dd8a92e95f5bf40e238b23a61e611651026eb74f74f075d1503cea115f12eae434
49716bddb2f34eeb53672119a3c55099ed58869e234079efb471fcb208fdd456f2a8799d14d6d1fa90b54100c300cfc95e25903c4a505f3b37d4f83da10618f3
c08200f17ea904ed5365823b67db956ea2d457012ac77aa47d28923e3ba499208663ab0db59ec7a5ed55a69603227c0866681945f44a60dcde172b160e01d7a0
45f3fac9818aa481a353e1f3266671f0738509c8c66b116c0c96f2f51cb268003c0573f07e5e616e430b0c04ea06f1ad47fbc0d1bf2265bf56ffcc26d5b85a4d
3702011af61957730354dc43d5092d0f39f1c2931f825fc4ec9e7b235156654346ff812d0997f488ba96d78e670ea798064814fc257e659dace84e6ae380d52b
1fa7947774247480634e07d04ef85293b128078a66cadd41f98f799b44d3c1dbf706264ac9dd1c8ce5440d365a1926506aff1cd8cd3f5baacaefb9841b82ad65
6edc54e26460944a3dd9461b293f67733d560c954952ef50ef545555575a7a974b591948003f578ef3066d8b957e126e5f05ba03b7303cceff7e8da3bd887f8b
078a51693973e2c15a971b548e6c076b61e297adeab377b4dbf171563d4b5fc78c15ad5fd2ab62b486ccd35d26a29e0ca241904a22a6c58c03b69be7a0602d51
3ee65368b115949109ae1b11d718ae55b45bf903f9eb074b75a07210a47291deb960b23939c9cb8dcec261c694713e26757efa9c2d9f2743d889c1b000541639
6baa3eb2d4f023f3f6a54bc296a177ddcaf5f0d12cee5ae12fd72dd456156b4e43ccd732b12369b60238c00e7e43af4fffce89dc6f86a0852e8a199e9aa4fb89
5f0ff6b1cd7bb32c6ec04b76b912020c3d9adba0ba82a02959c3b705cace5bb2c120e64c960ce1d8a573f93ecc17148af7a4f842e1088706b191b0ef290f5e07
71ca1af79b1f0c338ca0293bc5ab48d5f7701aeb4c35b367b648e6e29d0ca8a3921c813ae3e766946319ee6c8fdbaea20bc1a5be40f0758530e3eb49d0586b23
e2d3dda8c6fc14d0b2bf481ab8d22eb8b8e2dbd5f014f8f2146f902e00d3acc48ad227d9adc3293265f724ba42075e59d4638dc6f376a13751b16e317b29f548
a3516ad15d550ce3311ab4be8af19c29e7f4a375ee3f079b5e50a88f43c163fef622ae4b9aee0b24e39150b7c01d935705cc6cf4cc00ece2d3ca3fb8cfb9918c
cc42371fe70ec403c0d8140f26d5dd8b9003909656b027c1a7cb17433188da5625a3e7febb142dc494ac688a851e80902c204563caa0e254277c0195d0a99edb
4f8ee8f04ddc3db0da076ea0322b576376d1f92353d62eb03137695859cb5301f8bf337deb45f2e3b94ba774a6bf147650feb0e4ad0e6bc831e2becb1d73ebc9
74b5ad71c6f80b17f4faf84ed691a75a40e81cdcae4b371de88c0bcbbfe2e0edf1fd9e06b06b65a1b6e64b6888f7107e38013cc09eb3898ae71b0207951286ad
d339e6794679b604045ae73f324ecea63a124b9293c0aea466e862c565f74a84b2f5a2d96e1793e6db635db2cab0f010a875b2d9d89460fca1889f401b496fb0
0ea8118c2a8de46dcd5cdb4df048a1088a09a72c963976f8d6eddddce4fb52ac9d281171666d25a935bffcc644707c175f37fb8075495864218e825f7deacac6
89903ed1b0af2f04cbf9687bad9c0e9f419eb84d10f733931f13672fccc3b56ef3981a2c1acea47dcb7f70a84d5d587cb3724d3d24a0ea7460365cbac2e42059
0c46e5aa44305bde8ce52c92561dd592b37fd1ff924dd8d48a
```
</details>

### 9.4 InitAuth (type 7) over the deterministic Init2 of §9.3

Sender I (`WG_I`, private key `seq(0x10, 32)`), receiver R (`WG_R`, private key `seq(0x30, 32)`).
Here `WG_R < WG_I`, so the HKDF salt is `WG_R ‖ WG_I`.

| Value | Hex |
|---|---|
| `K_auth` (same from either side) | `7b6c270f1a012cc943cdb77b2422d5157fc5c4dfc2a509913a13a3030b52eff0` |
| `ts` | `18e9e659d5f60000` |
| `mac` = HMAC(`K_auth`, `WG_I ‖ ts ‖ Init2`)[:16] | `d586428ba8992caef70fa0b814399c1b` |
| InitAuth bytes 0..33 | `0718e9e659d5f60000d586428ba8992caef70fa0b814399c1b03a0a1a2a3a4a5a6a7` |
| SHA-256(InitAuth), 2354 bytes | `05500fc73937414eeda39e0cc488ae1591ceb50fa3bc2822899798649d86a76c` |

SQ frames with message id `deadbeef` (first 12 bytes each): `535101deadbeef00030718e9…` (1109 B),
`535101deadbeef0103e0ad0c…` (1109 B), `535101deadbeef020334f482…` (163 B). The rest of the message
is the Init2 of §9.3 unchanged. (A real responder refuses this exact message today because its `ts`
is outside ±2 min; the live cross-check above uses the current clock.)

### 9.5 The larger fragments (v0.5.8)

The InitAuth of §9.4 and the Resp2 of §9.3 cut at 1200 bytes, message id `deadbeef` (first 12
bytes of each datagram):

| Datagram | Length | First 12 bytes |
|---|---|---|
| InitAuth, fragment 0 of 2 | 1209 | `535101deadbeef00020718e9` |
| InitAuth, fragment 1 of 2 | 1163 | `535101deadbeef01028b1462` |
| Resp2, fragment 0 of 2 | 1209 | `535101deadbeef000204a0a1` |
| Resp2, fragment 1 of 2 | 1010 | `535101deadbeef0102064814` |

The payloads are bytes `[0, 1200)` and `[1200, len)` of the messages of §9.3 and §9.4; nothing
else differs from the 1100 cut.

---

## 10. The removed v1 exchange, and older peers (informative)

### 10.1 What v0.5.5 removed

From v0.2.0 to v0.5.4 a client had two exchanges. **v1** was the first two messages only: an
Init of type 1 and a Resp of type 2, with the layouts of Init2 and Resp2 (§3.1, §3.2), a
transcript without the `" v2"` suffix (§4.1), and of the values of §4.2 only `psk` and
`confirm`. The responder installed the PSK when it received the Init and the initiator when it
received the Resp; there was no InitConf and no Ack. It was the only exchange of clients before
v0.2.0. v0.2.0 added the four-message exchange of this document as "v2" (upstream commit
dc6b6d4) and kept v1 for peers on older clients.

v0.5.5 removed it (upstream commit a2e7333). Upstream's reasons: "a forged v1 Init made the
responder install a PSK, which let anyone holding two public keys keep a pair of nodes
disconnected" (`docs/spec.md` §2), and "With it gone, no map flag (set by the peer's
self-reported version, or by the coordinator) can put a node back on an exchange where a forged
Init installs a key" (the commit message). In the source, `core/pqpsk` lost `TypeInit`,
`TypeResp`, `Initiate`, `Respond` and `Finish`; `client/pq` lost `Peer.Legacy` and its two v1
handlers; the daemon's `pqFlags` became `pqAuthInit` (§7.2), which v0.5.8 removed in turn.

Who spoke v1 with whom, which is what a v0.5.8 node meets in a mixed mesh:

| Client | Speaks v1 (sends type 1, answers type 1) with a peer whose `client_version` in its map is |
|---|---|
| before v0.2.0 (v0.1.0 – v0.1.4) | anything: it has no other exchange |
| v0.2.0 | a `vX.Y.Z` release below v0.2.0 |
| v0.2.1 – v0.5.3 | anything but `dev` or a release at least v0.2.0: a release below v0.2.0, `""` (unknown), every other string |
| v0.5.4 | a `vX.Y.Z` release below v0.2.0 |
| v0.5.5 – v0.5.8 | nothing |

The authenticated-Init flag had the same history: v0.3.0 – v0.5.3 computed
`AuthInit = (client_version == "dev" OR Compare(client_version, "v0.3.0") >= 0)`, where a string
that is not `vX.Y.Z` sorts below every release; v0.5.4 – v0.5.7 computed it as in §7.2 (true
unless the version is a release below v0.3.0); v0.5.8 has no flag and authenticates every Init.
The v1 wire format and its engine rules are specified in the
[v0.5.4 chapter](../v0.5.4/06-pq-psk.md) (§3–§5, §7.5, vector §9.3), the earlier selection rules
in the chapters of their own versions.

### 10.2 Which clients a v0.5.8 node can establish a PSK with

| Peer's client | PSK with a v0.5.8 node | Why |
|---|---|---|
| v0.1.0 – v0.1.4 | **never** | They speak only v1. Their Inits (type 1) are dropped unread (§3.5). The v0.5.8 node sends them InitAuth, less and less often (§7.8), and they ignore it (checked at tag `v0.1.4`, §12). The v0.5.8 node keeps its random placeholder PSK for such a peer (§7.6), so no WireGuard handshake between the two completes: no traffic until the old client is updated. Up to v0.5.4 the pair spoke v1 |
| v0.2.0, v0.2.1 | **never (changed in v0.5.8)** | They send only bare Init2, which is dropped (§6.2), and cannot read the InitAuth the v0.5.8 node sends. Up to v0.5.7 the pair completed the exchange over plain Init2 on direct paths while the newer node's map showed the peer's version. Upstream's mesh test requires that a v0.2.0 client gets no PSK (`test/mesh/run.sh:372-381`) |
| v0.3.0 – v0.5.3 | yes | InitAuth. While the older node's map does not show the v0.5.8 node's version it offers v1, which goes unanswered; the exchange then completes at once if the v0.5.8 node holds the lower key, otherwise once that map shows the version (§7.2). As with v0.5.4 – v0.5.7 |
| v0.5.4 – v0.5.7 | yes, whatever the maps show | InitAuth in both directions, the 1100 cut (§7.9) |
| v0.5.8 | yes | InitAuth in both directions; the larger cut where §7.9 allows |
| a build that reports a version that is not `vX.Y.Z` | only if it implements InitAuth (the code of v0.3.0 or later) | It is sent nothing else, and its bare Init2 is refused (§7.2) |

The removal of v1 changed the outcome for clients before v0.2.0; v0.5.8's refusal of bare Init2
changes it for v0.2.0 and v0.2.1. Toward every client from v0.3.0 on, a v0.5.8 node sends and
accepts the same messages as a v0.5.4 – v0.5.7 node, on its own schedule (§7.3, §7.8, §7.10).
Two clients before v0.2.0 still speak v1 with each other, and two v0.2.x clients the exchange
over plain Init2: what a v0.5.8 node refuses is local to it.

### 10.3 What did not change

- `LABEL` (`subspace-pq-psk-v1`) was v1's label too; the exchange of this document differs from
  v1 in the transcript by the `" v2"` suffix and by the Init type byte, which the transcript
  covers.
- The SQ frame format (version byte 1) is the same for every message type, InitAuth included,
  and is the one v0.1.4 clients use (framing and fragment size verified against tag `v0.1.4`;
  §12). No new frame version was ever introduced: the 1200 cut of v0.5.8 uses the same header,
  and only the fragment count tells a receiver which cut it got.
- InitAuth (type 7) is spoken only between v0.3.0+ peers. Over relays v0.2.x clients cannot
  talk to v0.3.0+ clients at all: relayproto changed incompatibly in v0.3.0 (`07` §13).
- The retry back-off (§7.8), the late start (§7.3), `Renew` and the kicks (§7.10) are a
  schedule, not a format.

## 11. Docs vs code

- Note: `docs/spec.md` §2 writes `psk = HKDF(ss_e ‖ ss_R ‖ ss_I ‖ transcript_hash)`; v0.5.8 uses the
  transcript hash as the HKDF **salt**, not as part of the IKM, and derives 64 bytes (PSK + confirm
  key) with info `subspace-pq-psk-v1 psk+confirm`.
- Note: `docs/spec.md` §2 (open question) leans toward PQ messages on the WireGuard port; v0.5.8
  uses a separate UDP port, `wg_port + 1`, and relay channel 2.
- Note: `docs/spec.md` §2 says on failure the tunnel "keeps the last good PSK until it expires, then
  tears down"; v0.5.8 installs a random PSK after 10 min and drops the peer's WireGuard sessions
  (the interface and peer stay configured).
- Note: `docs/spec.md` §2 (updated for v0.3.0) describes the authenticated Init only in prose
  ("a timestamp and a MAC keyed from the X25519 static-static secret"); the type byte 7, the field
  order, the HKDF salt/info, the MAC input `WG_I ‖ ts ‖ Init2`, the ±2 min window and the
  answer-every-path rule exist only in code (`client/pq/auth.go:19-26,141-217,231-308`) and in
  §3.4/§7.5 here.
- Note: `docs/spec.md` §2 was updated for v0.5.8 ("from v0.5.8 an Init2 without the MAC is never
  answered", which matches the code) but still says "Responders process … 20 unauthenticated
  ones per second in total" and "fragment reassembly is capped per source address". In v0.5.8
  no unauthenticated Init is processed, so that budget is gone (§7.1), and reassembly is capped
  per IPv4 address or IPv6 /64 (§6.2), as `docs/spec.md` §10 says. Its "the responder finds the
  sender by checking that MAC per peer (cheap)" leaves out the scan budget of §7.11. Its last
  sentence, "A peer whose client version is unknown or not a release is treated as current
  (authenticated Init2)", is true of every peer in v0.5.8.
- Note: `docs/spec.md` §10 ("PQ exchange") agrees with the code in substance. Where it is looser:
  "The larger form is sent only as the first Init of an exchange to a peer on v0.5.8 or later":
  in the code, the first attempt since the last completed exchange, to a peer whose map version
  is a `vX.Y.Z` release of at least v0.5.8 (not a git-describe build), and never the attempt
  `Renew` starts (§7.9). "Through a relay, per peer: responses 3, then one per 10 s; Acks the
  same; own Inits 4": resent Acks have a bucket of their own (§7.11). "An authenticated Init, a
  verified response, or a valid WireGuard initiation from the peer starts the retry backoff
  over": also an established PSK, a new address list in a map, `KickAll` and `Renew`, and the
  WireGuard initiation only on the userspace datapath (§7.8). Its trial-MAC budget gives the
  rates (4/s, 32/s) without the bursts (8, 64).
- Note: `docs/spec.md` §10 calls the late start "8 s after it was due"; in the code the other
  side's exchange is due when the PSK is `Rotate + lateStart` = 128 s old, subject to its own
  retry back-off (§7.3).
- Note: the comment on `Peer.ClientVersion` (`core/api/api.go:494-496`) still says "Nodes use
  the v1 PQ exchange only with peers on a release older than v0.2.0". Nodes on v0.5.5 or later
  use it with nobody; since v0.5.8 the field decides only the fragment size (§7.2, §7.9).
- Note: `docs/spec.md` does not describe what happens when two exchanges cross beyond §10's
  "The lower key's exchange still wins a crossing, and it resends its Init to where the peer's
  came from". The rules of §7.3 exist only in code (`client/pq/pq.go:565-570,1047-1068,1135-1171,1256-1275,1391-1398`).
- Note: comments in `client/pq` still say "v2" ("our own v2 exchange" on `ownWins`, "v2
  initiator" and "v2 responder" in the peer state, "a v2 Init" on the InitAuth functions;
  `client/pq/pq.go:187,204,565`, `client/pq/auth.go:20,209,222`), and the test
  `TestV2Confirmation` keeps its name. They mean the only exchange there is.
- Note: the comment on `retryWait` says each attempt is "a 2.3 kB Init to up to four of the
  peer's addresses" (`client/pq/pq.go:548-549`); the first attempt of a rotation goes to one
  (§7.8), and since v0.5.8 an Init to a peer marked `LargeFragments` may be in two datagrams.
- Note: the comment on `fragPayload` says "An Init (2354 bytes with its MAC)" (`client/pq/frag.go:17-19`):
  it means the InitAuth; a bare Init2 is 2329 bytes and is no longer accepted in any cut.
- Note: the `awaiting` cap comment says "keep the newest few", but v0.5.8 evicts an arbitrary entry
  (Go map iteration order) when 4 are pending (`client/pq/pq.go:1175-1181`). Not an interop issue.
- Note: the package comment says "the other side starts a rotation the designated one is a few
  seconds late with" (`client/pq/pq.go:11-17`); "a few seconds" is `lateStart` = 8 s past the
  rotation time (§7.3).

## 12. Open questions

- From upstream history (outside the release snapshot), the basis for "clients before v0.2.0
  speak only v1" (§10): at tag `v0.1.4`, `core/pqpsk` has only `TypeInit` = 1 and `TypeResp` = 2
  with `Initiate`, `Respond` and `Finish`, and `client/pq/pq.go` handles only those two types;
  it reassembles any message of 1 to 4 fragments and then ignores every other type byte, so an
  Init2 or an InitAuth from a v0.5.8 node gets no answer. It uses the same SQ frame header
  (`'S','Q',1`, 1100-byte fragment payload) and `pq_port = wg_port + 1`. The first commit that
  has types 3–6 is `dc6b6d4`, which is not in tag `v0.1.4` (`git describe` gives
  `v0.1.4-10-gdc6b6d4`) and is an ancestor of the v0.2.0 release commit `48b692a`. v0.1.0 – v0.1.3 have no tags and were not examined; that they have
  no other exchange either rests on upstream's statements (the comment on `pqAuthInit` in
  v0.5.7, `docs/spec.md` §2) and on v2 first appearing after v0.1.4.
- The InitAuth MAC is checked against the expected peers first and then, within the budget,
  against every peer's `K_auth` (§7.11); there is no index by sender key (the sender key is not
  in the clear). A from-scratch responder may look the sender up some other way only if it
  reaches the same accept/drop decisions for authentic Inits.
- `minInitInterval` is checked when an InitAuth is opened, before the Init2 is decrypted, and a
  later failure (inner type, decryption, identity mismatch, tie-break) still uses up that second.
  A local DoS choice, not wire behaviour.
- The retry counter of §7.8 is not reset when a peer's `SPK` changes or its PSK fails closed
  (`client/pq/pq.go:313-326,839-843`), so the first exchange with a peer that re-enrolled under
  the same WireGuard key, if such a peer does not initiate itself, can wait for the back-off
  the old key earned. A re-enrolled node starts without a PSK and initiates, so this is not
  expected to be seen; no upstream test covers it.
- The v0.5.8 ↔ v0.5.7 rotation outcome of §7.3 (a v0.5.7 node holding the lower key whose Inits
  do not reach the v0.5.8 node) is derived from the code of both versions; upstream's mixed test
  checks that v0.5.7 nodes work next to v0.5.8 ones, not this case.
- With `-withhold-from-old-clients` set on the coordinator, a v0.5.7 node may get a peer entry
  without endpoints, PQ port and version (`04-netmap-and-policy.md`); upstream says such a node
  "keeps an exchange of its own pending that it can send nowhere" when it holds the lower key
  (`docs/spec.md` §10). That a v0.5.7 node's peer list then still has the relay address (it
  always added it) was not run.
