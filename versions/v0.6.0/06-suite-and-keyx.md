<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 06 — Crypto suite sx1 and the keyx PSK exchange (subspace v0.6.0)

Copyright (c) 2026, Mirae Research.

Since the redesign (v0.6.0-next, v0.5.15 and later) every public-key algorithm the network itself
depends on is in one
**crypto suite**, `sx1`, and the **keyx** exchange built on it has replaced the ML-KEM-768 PSK
exchange (`core/pqpsk`, gone). This chapter is the complete contract for both:

- §2: the suite (`core/crypto/suite/`): identifiers and tagged encodings, the length-prefixed
  hash, the KDF, the hybrid KEM (P-521 ECDH + ML-KEM-1024) and its combiner, the hybrid
  signature (ECDSA P-521 + ML-DSA-87) that signs network maps (`04` §10) and is the coordinator's
  identity key (`01` §8), the root signature (adds SLH-DSA; defined, not used on the wire), the
  AEAD.
- §3–§5: the keyx messages, key schedule and procedures (`core/keyx/keyx.go`), and the
  authenticated Init envelope (`client/pq/auth.go`); the second form of the first two messages,
  Init2 and the tagged Resp2, is in §3.5, §4.3 and §5.5.
- §6–§7: the UDP framing (`client/pq/frag.go`; sealed frames, `client/pq/seal.go`) and the protocol
  engine (`client/pq/pq.go`, `client/pq/budget.go`), with daemon wiring (`client/daemon/apply.go`,
  `client/daemon/wiring.go`, `client/daemon/daemon.go`). §7.10 has the engine's rules for the
  tagged form, the `pq-resp-tag` capability and making way; §7.11 to §7.13 sealed frames
  (`pq-sealed-frames`) and the exchange on WireGuard's own path (`pq-wg-port`). How the PSK is used by WireGuard is in
  `05-datapath.md` §7; relay transport (`ChannelPQ`) in `07-relay-protocol.md`.

Citations are `path:LINE` relative to commit `3724ec6` (tag `v0.6.0`, branch `main`).

**Changes in v0.6.0 in this chapter** (upstream `v0.5.22..v0.6.0`, 10 commits; README §4). No message, key schedule, suite,
frame or capability changed, `core/keyx` and `core/crypto` are the same to the byte, and every vector of §9 prints the
same output. What is new is when a node starts an exchange and where it sends it:

- **The side with the higher key may start the rotation**, 2 s before it is due, where only the exchanges it starts find a
  direct way (§7.3).
- **A rotation of a relayed pair** goes to the relay and to one other address, no longer to every one (§7.8).
- **An Init waits for no retry when a relay comes up**: it is sent through it at once (§7.9).
- A response that comes after the Init's 10 s is not taken any more (§7.4).
- What a relay delivers waits for the worker like the rest, in a lane of its own (§7.5).

**Changes in v0.5.22 in this chapter** (upstream `v0.5.21..v0.5.22`; README §4). No message, key
schedule, suite, frame or capability changed, `core/keyx` and `core/crypto` are the same to the byte,
and every vector of §9 prints the same output. What is new is how a receiver remembers what it took:

- **An Init dated more than 10 s ahead of the receiver doesn't move the replay mark.** Such times are
  remembered one by one, each is taken once, and what the peer dates rightly afterwards is taken at
  once (§7.5). The rule is the same for WireGuard's initiations and for punches; it has its home in
  the new §7.14.
- **The one-a-second exception** (§7.5) now is for an Init dated from 2 min before to 10 s after the
  receiver's time, and it doesn't wait for one that was dated outside of that.
- A peer's `client_version` is in the map only if it has the form of a build's (§7.2).
- The mesh's time that dates an Init is asked for as soon as the tunnel starts, and saved for one start
  only ([03 §5.10](03-node-api.md)).

**Changes in v0.5.21 in this chapter** (upstream `v0.5.20..v0.5.21`; README §4). No message, key
schedule, suite, frame or capability changed, and every vector of §9 prints the same output. New are
the clock that dates an Init, and some rules on when a message is too early or too late:

- **The time in an InitAuth** is the mesh's time, which nodes learn from the coordinator
  ([03 §5.10](03-node-api.md)), at the sender and at the receiver. The times a node sends only grow,
  a time of 2^63 or more is refused, and no comparison can wrap around (§3.4, §7.5).
- **Two windows beside the 2 minutes** (§7.1): a receiver forgets the last time it took from a peer
  once that is more than 2 min 5 s ahead of its own time (2 min before), and a sender goes back to
  an earlier time once the last one it sent is more than 2 min 10 s ahead.
- **One Init a second, with an exception:** an Init dated now doesn't wait for one that was not
  (§7.5).
- **An exchange that isn't finished in 10 s is over**, also if the system slept: a Conf or an Ack
  that comes later installs nothing (§7.4, §7.5).
- **Sealed fragments** count per source **and peer** (§6.4).
- *Not observable:* an SLH-DSA signature is computed twice and compared before it is given out
  (§2.6), and more of the buffers that held secrets are overwritten (`core/keyx`, `core/crypto`).

**Changes in v0.5.20 in this chapter** (upstream `v0.5.19..v0.5.20`, 8 commits; README §4). Nothing on the wire or in
the node changed: `core/keyx`, `core/crypto/suite` and `client/pq` are byte-for-byte those of v0.5.19. The upstream
spec was corrected on the clock rule and on ages (§11).

**Changes in v0.5.19 in this chapter** (upstream `v0.5.18..v0.5.19`, 112 commits; README §4). No
message, key schedule or suite changed: `core/keyx` and `core/crypto/suite` are byte-for-byte those
of v0.5.18. Two optional peer capabilities are new: `pq-sealed-frames`, a second kind of frame that
is encrypted and authenticated for one peer (§6.4, §7.11), and `pq-wg-port`, the exchange on the
direct path WireGuard has (§6.3, §7.12); §7.13 has the two together. §3.4: a message of type 7 that
is not exactly 3486 bytes long is dropped before any MAC is computed. §6.1, §7.5: a Conf and an
Ack, like a Resp, go in the framing of the message they answer. §7.4: copies of a response are checked
one after another, and the response of an exchange that has just completed, come again by a direct
way, says where the next rotation begins (new constant `lateResp`, §7.1). §7.8, §7.9: WireGuard's
path is one of the ways of an attempt; it is not used alone after a sleep or a change of network.
Put right without a change in the code: which `client_version` counts as v0.5.8 or later (§7.2),
what clocks that are apart do (§7.7, §8 items 9 and 10), and what a receiver does with the several
messages of one assembly and with fragments that name a completed one (§6.2).

**Changes in v0.5.18 in this chapter** (upstream `v0.5.17..v0.5.18`, 65 commits; README §4). No message, key schedule or frame changed. §2.5: upstream signs with a low ECDSA `s`; verification still takes either. §6.2: a second, different fragment for a place that is taken is kept beside the first, every message the fragments make is handed on for its own check, and a completed message is kept 2 s for a fragment that comes late (new constants `maxAltFrags`, `maxCandidates`, `lateTTL`, `maxLate`, §7.1). §7.5: of a peer's answered Inits only the newest is confirmed, a confirmed exchange ends the others, and the oldest (not an arbitrary one) makes room. §7.8: a rotation's first Init goes to the last direct address alone only if the map or the peer's WireGuard traffic vouches for that address (`SetLive`, §7.9). The key that hides the initiator's identity is wiped after use (`core/keyx`; not observable).

**Changes in v0.5.17 in this chapter** (upstream `v0.5.16..v0.5.17`, six commits; README §4). §7.1: key ages count sleep but not wall-clock steps (`Elapsed` reads a boot clock on Linux and macOS); new constant `firstContactSkew` (1 h). §7.5: the 2-minute window no longer refuses an InitAuth by itself — only the first one of a run must be within 1 h; a replay floor left by a clock that was ahead is dropped once the clocks agree; the clock warning needs two skewed Inits in a row. Nothing in the messages changed; the vectors print the same output.

**Changes from v0.6.0-next to v0.5.16 in this chapter.** All of them come from one upstream commit,
`aaee42f` ("pq: tagged responses (pq-resp-tag); reassembly pools per known endpoint; load check
on WireGuard responses"), one of the changes made between `2b5e305` and tag `v0.5.15`; nothing
in this chapter's scope changed again in v0.5.15 or v0.5.16.

- **Init2 and Resp2 (new).** An Init and a Resp have a second form under type bytes `0x15` and
  `0x16`. A Resp2 is a Resp followed by a 32-byte tag keyed from `ss_R`, which the initiator
  checks with one hash before any KEM work (§3.5, §4.3, §5.5). Conf and Ack are unchanged.
- **Capability `pq-resp-tag` (new).** A client reports it in its sync requests, the master
  copies it into the client's entry in its peers' maps, and a node sends a peer that has it only
  Init2s (§7.2, §7.10.1, §7.10.2). A responder answers each form in kind whatever its map says.
- **Making way (new).** The designated initiator no longer holds precedence from one attempt to
  the next: an exchange of its own that drew no response while it left the peer's Init
  unanswered is dropped when its retry falls due, and the peer's next Init is answered
  (§7.3, §7.10.3). The other side holds back a second attempt into an exchange of a lower-key
  peer that does not list the capability (§7.10.4).
- **Order of checks on a response (changed).** The form, the session id and (for a Resp2) the
  tag are checked before a response is counted against any budget (§7.4, §7.5).
- **Reassembly (changed).** Three pools instead of two, and an address and port a peer is known
  at is a source of its own (§6.2). Type `0x16` is allowed in three or four fragments.
- **Version strings.** v0.5.16 is a release, as every version since: a client reports its tag, today
  `v0.6.0` (§7.2).

At v0.5.16 `core/crypto` was byte-for-byte that of the v0.6.0-next commit. §2 is unchanged in
substance since, and the `suite` vectors print the same output. The `keyx` vectors print every line
they printed before, unchanged, and new lines for the tagged form (§9). The comparisons with v0.5.12 below
are kept as they were written for v0.6.0-next.

What changed from the v0.5.12 exchange (`core/pqpsk`): every KEM operation is the sx1 hybrid
(P-521 + ML-KEM-1024) instead of ML-KEM-768; every hash and KDF is SHA-512-based and labelled
with the suite name; the message types are `0x11`–`0x14` with a suite id in every header; tags
are 32 bytes; PSKs rotate every **30 s** and expire after **150 s** (were 120 s and 10 min); a
new cap bounds checks of forged responses across all peers (§7.4). Unchanged: the shape of the
exchange (Init, Resp, Conf, Ack; the responder installs on Conf, the initiator on Ack), the
InitAuth envelope (type 7) and its X25519/HMAC-SHA-256 key and MAC, the "SQ" framing with
fragments of 1100 or 1200 bytes, the PQ port and relay channel 2, and the engine's state
machines, tie-break, path choice and budgets. Nothing of `core/pqpsk` interoperates with keyx
(§10).

---

## 1. Overview

```
I -> R  InitAuth  (type 0x07, 3486 B) = timestamp ‖ MAC ‖ Init (type 0x11, 3461 B)
R -> I  Resp      (type 0x12, 3445 B)
I -> R  Conf      (type 0x13,   43 B)  R installs PSK
R -> I  Ack       (type 0x14,   43 B)  I installs PSK, rekeys WireGuard
```

- Each node has a **static sx1 KEM key pair** used only for this exchange. The public half
  (1701-byte encapsulation key, §2.4) is registered at enrollment in the JSON field
  `mlkem_static_pubkey` (the field kept its old name; `02` §2) and distributed in the signed
  NetMap as `peers[].mlkem_static_pubkey` (`core/api/api.go`; `04` §8), or, to a client that
  asked for it, as its SHA-256 in `peers[].mlkem_static_sha256` for a key the client has or may be
  expected to have (`03` §5.1.3). The exchange always uses the full key. The private half is persisted
  as its 130-byte encoding (ML-KEM seed ‖ P-521 scalar, §2.4) in the state field `kem_key`
  (`client/state/state.go:60`; `12` §12.5). Relays have a static key too (enrollment requires
  one) but never run the exchange.
- Each exchange uses a fresh **ephemeral sx1 KEM** key pair generated by the initiator.
- Three encapsulations: `ss_R` to the responder's static key (sent in the Init), `ss_E` to the
  initiator's ephemeral key and `ss_I` to the initiator's static key (both in the Resp).
  `psk = KDF(ss_E ‖ ss_R ‖ ss_I, salt = transcript hash)`; the transcript binds both WireGuard
  keys, both static KEM keys, the whole Init and both response ciphertexts. `ss_E` gives forward
  secrecy, `ss_R` and `ss_I` mutual authentication; each of the three needs both P-521 and
  ML-KEM-1024 broken. The initiator's WireGuard key travels encrypted under a key from `ss_R`.
  The coordinator never sees the PSK.
- The Init travels inside an **InitAuth** envelope (type 7) carrying a timestamp and a MAC keyed
  from the X25519 static-static secret of the two WireGuard keys. The responder checks it before
  any KEM work (§3.4, §7.5). It is the only Init a node sends or answers.
- Nothing is installed on an Init or a Resp: the responder installs on a valid Conf, the
  initiator on a valid Ack (`core/keyx/keyx.go:11-38`).
- **Tagged form.** Toward a peer whose map entry lists the capability `pq-resp-tag` (§7.2) the
  same exchange runs with two other type bytes: the InitAuth carries an **Init2** (type `0x15`,
  3461 B) and the answer is a **Resp2** (type `0x16`, 3477 B: a Resp and a 32-byte tag keyed
  from `ss_R`). The initiator checks that tag before any KEM work (§3.5). Conf and Ack are the
  same messages in both forms.
- **Sealed frames and WireGuard's path (new in v0.5.19).** The same messages may travel in frames
  sealed for the peer (§6.4, §7.11), and on the direct path WireGuard has with it (§7.12): each only
  toward a peer whose map entry lists the capability for it. Neither changes a message.

---

## 2. The crypto suite sx1 (normative)

`core/crypto/suite/` is the only upstream package that names a public-key algorithm; callers
handle opaque keys, ciphertexts and signatures (`core/crypto/suite/suite.go:3-20`). One suite is
registered (`core/crypto/suite/suite.go:31-35,130-132`):

| Item | sx1 |
|---|---|
| Suite id | `1` (`SX1`); id `0` is never valid |
| Name | ASCII `subspace-sx1` (12 bytes), the prefix of every hash label and KDF info (§2.2, §2.3) |
| KEM | P-521 ECDH + ML-KEM-1024 (FIPS 203), hybrid (§2.4) |
| Signature | ECDSA P-521 with SHA-512 + ML-DSA-87 (FIPS 204), hybrid (§2.5) |
| Root signature | the signature + SLH-DSA-SHAKE-256s (FIPS 205) (§2.6) |
| AEAD | ChaCha20-Poly1305 (RFC 8439), 32-byte key (§2.7) |
| KDF | HKDF-SHA-512 (RFC 5869) (§2.3) |
| Hash | SHA-512 over length-prefixed parts (§2.2) |

(`core/crypto/suite/sx1.go:13-28`.) `Go` implements every primitive in the standard library
except SLH-DSA (`core/crypto/slhdsa/`, checked against NIST ACVP vectors).

Notation: `‖` concatenation; `u16be(n)`, `u32be(n)` big-endian unsigned integers of 2 and 4
bytes; `lp(x) = u32be(len(x)) ‖ x`; labels and contexts are ASCII byte strings without
terminator.

### 2.1 Suite ids and tagged values

A **tagged** value is `u16be(suite id) ‖ encoding` (`Tag`, `Untag`,
`core/crypto/suite/suite.go:157-186`). Untagging fails on fewer than 2 bytes or id 0; a value of
an unknown id is refused (`ErrUnknownSuite`) and, where a particular suite is expected, a value of
another one (`ErrSuiteMismatch`). For sx1 the tag is the two bytes `00 01`.

Where tags appear:

| Value | Tagged? | Size |
|---|---|---|
| Coordinator identity public key (`EnrollResult.coordinator_key`, pinned in client and relay state) | **yes** | 2 + 2725 = **2727** bytes, starting `00 01 04` |
| Its sealed private key at rest on the coordinator (`13` §13.7) | yes | 2 + 98 |
| A map signature (`SignedNetMap.sig`) | no | ≤ 4772 bytes (§2.5) |
| A node's static KEM public key (`mlkem_static_pubkey`) | **no** | 1701 bytes |
| A node's static KEM private key (`kem_key` in client state) | no | 130 bytes |
| keyx messages | the suite id is a field of every message header (§3) | |

A verifier parses a tagged public key with `ParsePublicKey` (untag, look the suite up, parse the
rest with that suite's signature, `core/crypto/suite/suite.go:188-199`); an implementation that
knows only sx1 MUST refuse any tag other than `00 01`.

### 2.2 Hash

```
Hash(label, part_1, …, part_n) = SHA-512( lp("subspace-sx1 " ‖ label) ‖ lp(part_1) ‖ … ‖ lp(part_n) )
```

64 bytes (`core/crypto/suite/hybrid.go:111-128`). The suite name and one space are prefixed to
the label, and the label itself is length-prefixed like every part, so no two different part
lists hash the same input. Example (`vectors/suite`): `Hash("kat", "a", "b")` hashes
`0000001073756273706163652d737831206b617400000001610000000162` =
`4a60a448…1f9fe9f`.

### 2.3 KDF

```
KDF(secret, salt, info, n) = HKDF-SHA-512(ikm = secret, salt = salt, info = "subspace-sx1 " ‖ info, L = n)
```

RFC 5869 extract-then-expand (Go `crypto/hkdf.Key(sha512.New, …)`,
`core/crypto/suite/hybrid.go:107-109`). keyx uses it with info `keyx identity` and `keyx psk`
(§4), and for the tagged response with `keyx resp auth` and `keyx resp tag` (§4.3).

### 2.4 KEM (P-521 ECDH + ML-KEM-1024)

Encodings (`core/crypto/suite/hybrid.go:132-150`):

| Value | Layout | Size |
|---|---|---|
| encapsulation key `ek` (public) | ML-KEM-1024 `ek` (1568) ‖ P-521 public point, SEC 1 **uncompressed** (`04 ‖ X ‖ Y`, 133) | **1701** |
| decapsulation key `dk` (private) | ML-KEM-1024 seed `d ‖ z` (64) ‖ P-521 private scalar, big-endian (66) | **130** |
| ciphertext `ct` | ML-KEM-1024 `ct` (1568) ‖ ephemeral P-521 public point, uncompressed (133) | **1701** |
| shared key `ss` | | **32** |

Parsing (`core/crypto/suite/hybrid.go:164-192`): an `ek` MUST be exactly 1701 bytes, its first
1568 a valid ML-KEM-1024 encapsulation key (FIPS 203 modulus check; Go
`mlkem.NewEncapsulationKey1024`) and its last 133 a valid P-521 point (Go
`ecdh.P521().NewPublicKey`: uncompressed form, on the curve, not the identity). A `dk` MUST be
exactly 130 bytes, the scalar in `[1, n−1]` (Go `ecdh.P521().NewPrivateKey`). Anything else is
`ErrMalformed`. The P-521 public point of a `dk` is computed from the scalar; the ML-KEM key is
expanded from the 64-byte seed (FIPS 203 `ML-KEM.KeyGen_internal(d, z)`).

```
Encaps(ek):
    (ss_pq, ct_pq) = ML-KEM-1024.Encaps(ek[0:1568])          # FIPS 203, 32 fresh random bytes m
    e              = fresh P-521 scalar;  ct_dh = e·G (uncompressed, 133 B)
    ss_dh          = X-coordinate of e·PK_dh, 66 bytes big-endian   # PK_dh = ek[1568:1701]
    ss             = Hash("kem", ss_pq, ss_dh, ct_pq, ct_dh, PK_dh)[0:32]
    return (ss, ct_pq ‖ ct_dh)

Decaps(dk, ct):
    require len(ct) == 1701                                  else fail
    ss_pq = ML-KEM-1024.Decaps(dk_pq, ct[0:1568])            # implicit rejection, never fails on a well-sized ct
    ct_dh = ct[1568:1701];  require a valid P-521 point      else fail
    ss_dh = X-coordinate of scalar·ct_dh (66 B);  require not the point at infinity   else fail
    return Hash("kem", ss_pq, ss_dh, ct[0:1568], ct_dh, PK_dh)[0:32]   # PK_dh = this key's own point
```

(`core/crypto/suite/hybrid.go:204-270`.) The **combiner** is the suite hash with label `kem`
over five parts, so the exact input is

```
SHA-512( u32be(16) ‖ "subspace-sx1 kem"
       ‖ u32be(32)   ‖ ss_pq
       ‖ u32be(66)   ‖ ss_dh
       ‖ u32be(1568) ‖ ct_pq
       ‖ u32be(133)  ‖ ct_dh
       ‖ u32be(133)  ‖ PK_dh )[0:32]
```

It hashes both shared secrets with the ML-KEM ciphertext, the ECDH ciphertext (the ephemeral
point) and the recipient's ECDH public key (as X-Wing does for the classical half), so the shared
key needs both halves broken. `ss_dh` is the full 66-byte X coordinate (Go `ecdh` `ECDH()`
output for P-521, leading zero bytes kept).

Known answer (`vectors/suite`, the inputs of upstream `TestSX1KnownAnswers`): `dk` = bytes
`00 01 02 … 81` with byte 64 set to `00`; ML-KEM randomness `m` = 32 × `42`; ephemeral scalar =
`00` followed by 65 × `01` → `ss = 17c428fcebc48155f5fc0983b9e172eb508caca2b069d6d9fb33ef49a4d0b89c`,
SHA-256(`ek`) `3be9bf1f…4a09`, SHA-256(`ct`) `8f8b7ddf…614e` (full hex in the vector output).

### 2.5 Signature (ECDSA P-521 + ML-DSA-87)

Encodings (`core/crypto/suite/hybrid.go:274-302`):

| Value | Layout | Size |
|---|---|---|
| public key | ECDSA P-521 public point, uncompressed (133) ‖ ML-DSA-87 public key (2592) | **2725** (tagged: 2727) |
| private key | ECDSA P-521 scalar, big-endian (66) ‖ ML-DSA-87 seed ξ (32) | 98 |
| signature | `u16be(L)` ‖ ECDSA signature, ASN.1 DER `SEQUENCE { r INTEGER, s INTEGER }` (`L` bytes, at most 143) ‖ ML-DSA-87 signature (4627) | `2 + L + 4627`, at most **4772** |

Signing and verifying with a **context** string (at most 255 bytes; longer is an error,
`ErrContext`) (`core/crypto/suite/hybrid.go:375-451`):

```
m = SHA-512( lp("subspace-sx1 sig") ‖ lp(context) ‖ lp(message) )       # 64 bytes; = Hash("sig", context, message)

Sign(context, message):
    ecdsa_sig = ECDSA-Sign_P521(sk_ec, m)          # the 64-byte m is the digest: no further hashing
    if s > ⌊n/2⌋: ecdsa_sig = DER(r, n − s)        # v0.5.18: low s (n = the order of P-521)
    mldsa_sig = ML-DSA-87.Sign(sk_pq, m, ctx = context)      # FIPS 204 pure ML-DSA, hedged
    return u16be(len(ecdsa_sig)) ‖ ecdsa_sig ‖ mldsa_sig

Verify(pub, context, message, sig):
    require len(context) ≤ 255 and len(sig) ≥ 2
    L = u16be(sig[0:2]);  require len(sig) == 2 + L + 4627
    m = as above
    ok_ec = ECDSA-Verify_P521(pub[0:133], m, sig[2:2+L])      # DER; r, s in [1, n−1]
    ok_pq = ML-DSA-87.Verify(pub[133:2725], m, sig[2+L:], ctx = context)
    accept iff ok_ec AND ok_pq
```

Details a byte-exact verifier must match:

- **ECDSA input.** `m` is passed to ECDSA as the message hash. P-521's order has 521 bits, so
  the 512-bit `m` is used whole as the integer `e` (FIPS 186-5 / SEC 1 truncation to the
  leftmost `min(512, 521)` bits). Go `ecdsa.VerifyASN1` parses strict DER and does not require
  low-`s`; a verifier MUST accept both `s` and `n − s`.
- **Low `s` when signing (v0.5.18; `core/crypto/suite/hybrid.go:384-386,396-411`).** Of every
  ECDSA signature `(r, s)` there is a second one that verifies, `(r, n − s)`, which anybody can
  make from the first. Upstream's signer now emits the one with `s ≤ ⌊n/2⌋` (it parses the DER
  it made and, where `s` is in the upper half, encodes `(r, n − s)` again; the length prefix
  `L` is that of the bytes emitted). Verification did not change and still takes either:
  signers before v0.5.18 made both, so a map signed by an earlier coordinator, or a stored
  signature, may carry a high `s`. A signer SHOULD emit the low `s`; a verifier MUST NOT
  require it. The ML-DSA half is untouched.
- **ML-DSA input.** Pure ML-DSA (FIPS 204 Algorithm 3, not HashML-DSA) over the 64-byte `m`,
  with the **same context string** as its FIPS 204 context: `M' = 0x00 ‖ u8(len(context)) ‖
  context ‖ m` (Go `mldsa.Verify(pk, m, sig, &mldsa.Options{Context: context})`). The context is
  therefore bound twice, in `m` and in `M'`.
- **Both** halves MUST verify; a signature with either half invalid, a wrong length prefix, or
  any trailing or missing byte is refused (`ErrVerify`). Parsing a public key requires exactly
  2725 bytes, a valid uncompressed P-521 point and a valid ML-DSA-87 key
  (`core/crypto/suite/hybrid.go:332-346`).
- ECDSA and ML-DSA signing are both randomized, so signatures are not reproducible: vectors are
  verification vectors.

Contexts in use at v0.6.0: **`subspace netmap`** (15 bytes) for network maps (`04` §10;
`core/api/api.go:292`). No other everyday signature travels on the wire. Known answer
(`vectors/suite`): private key `00` ‖ 97 × `07`, context `kat`, message `known answer`; the
signature is upstream's `core/crypto/suite/testdata/sx1_sig.hex` (4768 bytes, `L` = 139).

### 2.6 Root signature (defined, not used on the wire)

`RootSignature()` adds SLH-DSA-SHAKE-256s to the hybrid signature for keys that sign rarely and
must outlast a break of lattice cryptography (`core/crypto/suite/root.go:11-22`):

- public key = hybrid public key (2725) ‖ SLH-DSA public key `PK.seed ‖ PK.root` (64) = 2789 bytes;
- private key = hybrid private key (98) ‖ SLH-DSA private key (128);
- signature = `u16be(len(hybrid sig))` ‖ hybrid signature made under the label `rootsig`
  instead of `sig` ‖ SLH-DSA signature (29 792 bytes) of the same digest
  `m = SHA-512(lp("subspace-sx1 rootsig") ‖ lp(context) ‖ lp(message))` with the context as its
  FIPS 205 context (pure SLH-DSA, `M' = 0x00 ‖ u8(len(ctx)) ‖ ctx ‖ m`);
- all three halves must verify (`core/crypto/suite/root.go:113-131`).
- Upstream's signer computes the SLH-DSA half twice, and gives no signature (`ErrFault`) unless the
  two are the same (v0.5.21; `core/crypto/slhdsa/slhdsa.go:166-187`): after a computing error in one
  of the lower trees a signature still verifies, but a one-time key inside has signed a second
  value. Whoever signs with SLH-DSA SHOULD do the same. A verifier notices nothing of it.

At v0.6.0 **nothing calls it** outside `core/crypto/`: the coordinator identity key, the map
signature and the release manifests (`10`, still Ed25519 + ML-DSA-65) are not root signatures.
A client need not implement SLH-DSA. (The package comment says root signatures are meant for the
root CA, the release key and the master's identity; see §11.)

### 2.7 AEAD

ChaCha20-Poly1305 (RFC 8439): 32-byte key, 12-byte nonce, 16-byte tag
(`core/crypto/chacha20poly1305`). keyx uses it once per exchange with an all-zero nonce under a
key used only once (§3.1).

### 2.8 Other primitives keyx uses

| Symbol | Meaning |
|---|---|
| `X25519(sk, pk)` | RFC 7748 X25519 (Go `crypto/ecdh`); fails on an all-zero result (low-order `pk`). Used only for the InitAuth key (§3.4) and the keys of sealed frames (§6.4). |
| `HKDF256(ikm, salt, info, L)` | RFC 5869 HKDF-SHA-256 (Go `crypto/hkdf.Key(sha256.New, …)`). Only for the InitAuth key and the keys of sealed frames (§6.4). |
| `HMAC256(k, x)` | HMAC-SHA-256; `[:16]` = first 16 bytes. InitAuth MAC only. |
| `WG_I`, `WG_R` | 32-byte WireGuard (X25519) public keys of initiator / responder |
| `SPK_I`, `SPK_R` | 1701-byte static sx1 KEM encapsulation keys |
| `sid` | 8 random bytes chosen by the initiator per exchange |
| `u64be(n)` | 8-byte big-endian unsigned integer |

---

## 3. Messages (normative)

Every keyx message starts with the same 11-byte header (`core/keyx/keyx.go:73-82,212-217`):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | type: `0x11` Init, `0x12` Resp, `0x13` Conf, `0x14` Ack; `0x15` Init2, `0x16` Resp2 (§3.5) |
| 1 | 2 | suite id, `u16be`: `00 01` (sx1) |
| 3 | 8 | `sid` |

A message is accepted only if its length is exactly the size for its type under the receiver's
suite, its type byte is the expected one and its suite id equals the receiver's
(`core/keyx/keyx.go:334-336`); every node of a network uses the same suite (`DefaultSuite = SX1`,
`core/keyx/keyx.go:109-113`).

| Type byte | Name | Direction | Size (bytes) |
|---|---|---|---|
| `0x07` | InitAuth | I → R | 3486 (25 + Init or Init2); the only way an Init or an Init2 travels (`client/pq/auth.go:21-36`) |
| `0x11` | Init | I → R | 3461; only inside InitAuth; on its own dropped at reassembly |
| `0x12` | Resp | R → I | 3445 |
| `0x13` | Conf | I → R | 43 |
| `0x14` | Ack | R → I | 43 |
| `0x15` | Init2 | I → R | 3461; an Init under another type byte (§3.5); only inside InitAuth; on its own dropped at reassembly |
| `0x16` | Resp2 | R → I | 3477 (a Resp and a 32-byte tag, §3.5); the answer to an Init2 and to nothing else |

(`core/keyx/keyx.go:61-71,92-99,112-116`.) Every other first byte — including the old network's types 1–6
— is dropped at reassembly, before any cryptographic work (§6.2 step 3).

### 3.1 Init (3461 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 11 | header: `11 00 01` ‖ `sid` |
| 11 | 1701 | `epk_I`: ephemeral sx1 KEM encapsulation key |
| 1712 | 1701 | `ct_R`: `Encaps(SPK_R)` ciphertext |
| 3413 | 48 | `id_ct` = `AEAD-Seal(key = K_id, nonce = 0^12, plaintext = WG_I, ad = bytes[0:3413])` (32-byte ciphertext ‖ 16-byte tag) |

where `(ss_R, ct_R) = Encaps(SPK_R)` and

```
K_id = KDF(ss_R, salt = sid, info = "keyx identity", 32)     # HKDF-SHA-512, info "subspace-sx1 keyx identity"
```

(`core/keyx/keyx.go:219-225,265-309`). The associated data is the whole message before `id_ct`,
header included. An Init2 (§3.5) has the same layout under type byte `0x15`; its associated data
therefore differs in that byte, and so does the 16-byte tag at the end of `id_ct`.

### 3.2 Resp (3445 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 11 | header: `12 00 01` ‖ `sid` (copied from the Init) |
| 11 | 1701 | `ct_E`: `Encaps(epk_I)` ciphertext |
| 1712 | 1701 | `ct_I`: `Encaps(SPK_I)` ciphertext |
| 3413 | 32 | `confirm` |

(`core/keyx/keyx.go:397-410`). A Resp2 (§3.5) is these 3445 bytes under type byte `0x16`,
followed by 32 more.

### 3.3 Conf / Ack (43 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 11 | header: `13 00 01` ‖ `sid` (Conf) or `14 00 01` ‖ `sid` (Ack) |
| 11 | 32 | tag: `t_conf` (Conf) or `t_ack` (Ack) |

(`core/keyx/keyx.go:528-547`). A receiver accepts one iff it is exactly 43 bytes and equal, in
constant time, to the expected message (type, suite id, `sid` and tag all at once). Both are the
same in an exchange begun with an Init2: types `0x13` and `0x14`, with the tags of that exchange's
own key schedule (§4.2).

### 3.4 InitAuth (type 7, 3486 bytes)

(`client/pq/auth.go:21-36,234-295`, `client/pq/seal.go:91-115`)

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | type: `0x07` |
| 1 | 8 | `ts`: `u64be`, the time of sealing in **Unix nanoseconds**, by the mesh's time (below) |
| 9 | 16 | `mac` |
| 25 | 3461 | a complete Init (§3.1, type byte `0x11`) or Init2 (§3.5, type byte `0x15`) |

```
K_auth = HKDF256(ikm  = X25519(wg_sk_self, WG_peer),
                 salt = min(WG_I, WG_R) ‖ max(WG_I, WG_R),     # the two 32-byte public keys, bytewise order
                 info = "subspace-pq-init-auth",               # 21 bytes
                 L    = 32)
mac    = HMAC256(K_auth, WG_I ‖ ts ‖ init)[:16]               # WG_I = the sender's (initiator's) public key
                                                              # init = bytes 25..3486, its type byte included
```

The envelope is unchanged from v0.5.12 except for the Init inside: it is still keyed with
SHA-256 and the label `subspace-pq-init-auth`, not with the suite. Both sides derive the same
`K_auth` (`pairKeys`, `client/pq/seal.go:91-134`, which derives the keys of sealed frames, §6.4, from
the same X25519 secret; `initMAC`, `client/pq/auth.go:234-240`; `sealInit`,
`client/pq/auth.go:287-295`). The HKDF **salt** is the sorted key pair and the info
is the fixed label; the key does not depend on the KEM keys. A node computes `K_auth` for every
peer when the peer set is built (`SetPeers`, `client/pq/pq.go:462-511`; `SetIdentity`,
`client/pq/auth.go:135-151`).

**The time (changed in v0.5.21).** `ts` is the time by the clock the nodes of a network share: the
coordinator's, as far as the sender knows it ([03 §5.10](03-node-api.md)). A client that keeps no
such time takes its system's clock; the message is the same, and a receiver can't tell. The value is
an unsigned number from 0 to 2^63 − 1 (a time in 2262): a sender whose clock shows less or more
sends the nearest of the two, and a receiver refuses anything larger (§7.5). How upstream chooses it
(`initTime`, `client/pq/auth.go:250-285`, `client/meshtime/meshtime.go:304-315`):

```
T    = the time now, in ns since 1970, no less than 0 and no more than 2^63 − 1
last = the ts of the InitAuth this node sent last, to whichever peer; 0 after a start
ts   = T           if T > last  or  last − T > 130 s          # sentWindow, 2 min 10 s
     = last + 1    otherwise
```

So the times of a node only grow, also when its time was set back a little: a peer takes an Init
only if it is newer than the last that was not well ahead of the peer's own time (§7.5), and up to
v0.5.21 only if it is newer than the last. Only if the last one was more than 2 min 10 s ahead does
the node go back to the right time at once. By then the peers have refused the last one, or keep it
apart from what comes after it (§7.14), or, up to v0.5.21, forget it, which they do from 2 min 5 s on
(`takenWindow`, §7.5); the 5 s between the two are for what two nodes' times may differ by. A sender SHOULD choose `ts` this way. A new InitAuth to a peer MUST NOT
carry a `ts` that isn't later than that of the one before, except after such a correction.

**Interop note (no `K_auth`):** if X25519 fails (a low-order peer key) the peer has no `K_auth`:
**no exchange is ever started with it** and nothing it sends can match, so the pair has no PSK.

**Size (changed in v0.5.19).** The size is part of the format: a message of type 7 whose length is not
exactly **3486** bytes is no InitAuth, and a receiver MUST drop it without an answer and without
computing a MAC over it (`client/pq/auth.go:353-357`). Up to v0.5.18 any type-7 message longer than
25 bytes had its MAC checked first, and a wrong size was found out only by the Init inside. No client
of this network ever sent one of another size.
The Init inside is built exactly as in §5.1 and is the one the transcript (§4.1) covers; the
envelope is **not** part of the transcript. A type-7 message whose inner type is neither `0x11`
nor `0x15` is dropped after its MAC and timestamp were accepted (`client/pq/pq.go:1645-1648`).
The MAC covers the inner message whole, so the form an initiator asked for (Init or Init2) is
authenticated with the rest.

**Interop note (a client from before Init2):** a v0.6.0-next client checks the inner type
against `0x11` alone. It accepts the envelope of an InitAuth that carries an Init2 (the `ts` is
recorded as that peer's newest, and its one-per-second slot is used, §7.5) and then drops the
message without answering.

### 3.5 Init2 and Resp2: the tagged response (types `0x15` and `0x16`)

New since v0.6.0-next (`core/keyx/keyx.go:17-23,67-70,115-116,242-263,271-276,397-410`). The first
two messages of the exchange have a second form.

**Form** in this chapter always means this: the pair of message types an exchange uses, Init and Resp
or Init2 and Resp2. How a message travels, in sealed frames or in the clear and in which cut, is its
**framing** (§6.1), a different matter: each form travels in every framing, and nothing said here of
the form of a message says anything of its framing.
**Init2** is an Init (§3.1) whose type byte is `0x15`: 3461 bytes, the same fields at the same
offsets, made by the same procedure (§5.1).

| Offset | Size | Field |
|---|---|---|
| 0 | 11 | header: `15 00 01` ‖ `sid` |
| 11 | 1701 | `epk_I` |
| 1712 | 1701 | `ct_R` |
| 3413 | 48 | `id_ct` = `AEAD-Seal(key = K_id, nonce = 0^12, plaintext = WG_I, ad = bytes[0:3413])` |

**Resp2** (3477 bytes) is a Resp (§3.2) under type byte `0x16`, followed by a tag:

| Offset | Size | Field |
|---|---|---|
| 0 | 11 | header: `16 00 01` ‖ `sid` (copied from the Init2) |
| 11 | 1701 | `ct_E`: `Encaps(epk_I)` ciphertext |
| 1712 | 1701 | `ct_I`: `Encaps(SPK_I)` ciphertext |
| 3413 | 32 | `confirm` (§4.2, of the exchange whose `init` is the Init2) |
| 3445 | 32 | `resp_tag` (§4.3), computed over bytes `[0:3445]` |

The type byte of the Init2 is part of the AEAD's associated data (§3.1), of the InitAuth MAC
input (§3.4) and of the transcript (§4.1). An Init2 and an Init made from the same inputs
therefore share `sid`, `epk_I`, `ct_R`, `ss_R`, `K_id` and the 32 ciphertext bytes of `id_ct`,
and differ in the 16-byte AEAD tag, in `th`, and in `psk`, `confirm`, `t_conf` and `t_ack`. A
message of one form cannot be made into the other on the way.

The tag is keyed from `ss_R`, the shared key of `ct_R` in the Init2, and `sid`. Only the
responder the Init2 was made for and its initiator can compute it, and both values are new with
every Init2, so a tag made for one exchange says nothing in another. An initiator checks it with
one hash and one HKDF, before the two decapsulations a response otherwise costs (§5.5).

Rules:

- An Init2 travels only inside an InitAuth (§3.4), like an Init. A bare Init2 is dropped at
  reassembly (§6.2).
- A responder that knows the form MUST answer an **Init2 with a Resp2 and an Init with a Resp**,
  whatever its map says about the sender (`Respond`, `core/keyx/keyx.go:338-411`;
  `client/pq/pq.go:1637-1648`). It MUST NOT answer an Init2 with a Resp or an Init with a Resp2.
- An initiator accepts only the form its Init asked for: a Resp2 of exactly 3477 bytes with a
  valid `resp_tag` for an Init2, a Resp of exactly 3445 bytes for an Init. A response in the
  other form is dropped and the exchange stays pending. There is no falling back from one form
  to the other within an exchange or between attempts (§7.10.2). The framing of a response is **not**
  checked: one of the right form is taken whether it came sealed or in the clear and in either cut,
  however the Init was sent (`client/pq/pq.go:1877-1934`).
- Conf and Ack are unchanged (§3.3).
- Which form a node starts with a peer is decided by the peer's `caps` in the signed map
  (`pq-resp-tag`, §7.2). A client that does not implement the form never sees a Resp2, because
  it never sends an Init2; it leaves an Init2 unanswered (§3.4, Interop note).

---

## 4. Key schedule and transcript (normative)

### 4.1 Transcript hash

```
th = Hash("keyx transcript", WG_I, WG_R, SPK_I, SPK_R, init, ct_E, ct_I)
   = SHA-512( u32be(28)   ‖ "subspace-sx1 keyx transcript"
            ‖ u32be(32)   ‖ WG_I
            ‖ u32be(32)   ‖ WG_R
            ‖ u32be(1701) ‖ SPK_I
            ‖ u32be(1701) ‖ SPK_R
            ‖ u32be(3461) ‖ init          // the complete Init, header included; not the InitAuth envelope
            ‖ u32be(1701) ‖ ct_E
            ‖ u32be(1701) ‖ ct_I )        // 64 bytes
```

(`core/keyx/keyx.go:330-332`). The roles are fixed by who sent the Init, not by key order.
`init` is the message as sent, so in the tagged form it is the Init2 with its type byte `0x15`:
the two forms never share a transcript hash. The Resp2's own type byte and its `resp_tag` are not
part of the transcript.

### 4.2 Derivation

```
okm     = KDF(ikm = ss_E ‖ ss_R ‖ ss_I, salt = th, info = "keyx psk", 128)   # info on the wire: "subspace-sx1 keyx psk"
psk     = okm[0:32]
confirm = okm[32:64]        # in the Resp
t_conf  = okm[64:96]        # in the Conf
t_ack   = okm[96:128]       # in the Ack
```

(`core/keyx/keyx.go:311-328`). The tags are taken directly from the KDF output (no HMAC as in
v0.5.12). All tag comparisons are constant-time.

### 4.3 Response tag (Resp2)

```
K_resp   = KDF(ikm = ss_R, salt = sid, info = "keyx resp auth", 32)     # info on the wire: "subspace-sx1 keyx resp auth"
body     = resp2[0:3445]                # 16 00 01 ‖ sid ‖ ct_E ‖ ct_I ‖ confirm: all of the Resp2 before the tag
resp_tag = KDF(ikm = K_resp, salt = Hash("keyx resp tag", body), info = "keyx resp tag", 32)
         = HKDF-SHA-512( ikm  = K_resp,
                         salt = SHA-512( u32be(26) ‖ "subspace-sx1 keyx resp tag" ‖ u32be(3445) ‖ body ),   // 64 bytes
                         info = "subspace-sx1 keyx resp tag",
                         L    = 32 )
```

(`respKey`, `respTag`, `core/keyx/keyx.go:242-263`.) `ss_R` and `sid` are those of the Init2
(§3.1): the same `ss_R` that keys `K_id`, under another info. `K_resp` depends on nothing in
the response, so an initiator derives it when it makes the Init2 and keeps it with the pending
exchange, to be wiped with it (`core/keyx/keyx.go:295-297,519-526`); the responder derives it
from the `ss_R` it decapsulated. The tag covers every byte of the Resp2 before it, the type
byte and `confirm` included. It is compared in constant time. `K_resp` and `resp_tag` are not
inputs to `th`, `psk` or the other tags (§4.1, §4.2).

---

## 5. Cryptographic procedures (normative)

### 5.1 Initiator: create Init

```
initiate(t, WG_R, SPK_R):                        # t = 0x11 (Init) or 0x15 (Init2, §3.5)
    ekR  = parse_ek(SPK_R)                       or fail Malformed       # §2.4
    esk  = sx1 KEM KeyGen()                      # fresh ephemeral
    (ss_R, ct_R) = Encaps(ekR)
    sid  = random(8)
    hdr  = t ‖ 00 01 ‖ sid ‖ ek(esk) ‖ ct_R
    msg  = hdr ‖ AEAD-Seal(K_id(ss_R, sid), 0^12, WG_I, ad = hdr)
    pending = {sid, WG_R, SPK_R, esk, ss_R, init = msg}
    if t == 0x15: pending.tagged = true;  pending.K_resp = K_resp(ss_R, sid)     # §4.3
    return msg
```

(`Initiate`, `Initiate2`, `core/keyx/keyx.go:265-309`)

### 5.2 Responder: Init → Resp

```
respond(msg):
    require len(msg) == 3461, msg[0] ∈ {0x11, 0x15}, msg[1:3] == 00 01       else Malformed
    sid, epk_I, ct_R, id_ct = split(msg)
    ss_R = Decaps(dk_static, ct_R)                                          else Malformed
    WG_I = AEAD-Open(K_id(ss_R, sid), 0^12, id_ct, ad = msg[0:3413])        else Auth
    SPK_I = lookup(WG_I)  (must be a current peer in the NetMap)            else UnknownPeer
    parse_ek(SPK_I) else UnknownPeer;  parse_ek(epk_I) else Malformed
    (ss_E, ct_E) = Encaps(epk_I)
    (ss_I, ct_I) = Encaps(SPK_I)
    th = transcript(WG_I, WG_R = self, SPK_I, SPK_R = self, msg, ct_E, ct_I)
    psk, confirm, t_conf, t_ack = derive(ss_E, ss_R, ss_I, th)
    resp = 0x12 ‖ 00 01 ‖ sid ‖ ct_E ‖ ct_I ‖ confirm
    if msg[0] == 0x15:                                                       # an Init2 is answered with a Resp2 (§3.5)
        resp[0] = 0x16
        resp = resp ‖ resp_tag(K_resp(ss_R, sid), resp)                      # §4.3, over the 3445 bytes so far
    return resp, {sid, peer = WG_I, psk, t_conf, t_ack}
```

(`core/keyx/keyx.go:338-411`). The engine's `lookup` answers only for the peer the InitAuth MAC
identified (§7.5): an Init whose encrypted identity is any other key fails with UnknownPeer
(`client/pq/pq.go:1677-1683`).

### 5.3 Initiator: Resp → result

```
finish(pending, resp):
    require the form pending asked for and resp[1:3] == 00 01:              else Malformed
        pending.tagged ? (len(resp) == 3477, resp[0] == 0x16)
                       : (len(resp) == 3445, resp[0] == 0x12)
    require resp[3:11] == pending.sid and pending not wiped                 else Session
    if pending.tagged:                                                      # before any KEM work
        require resp[3445:3477] == resp_tag(pending.K_resp, resp[0:3445]) (constant time)   else Auth (pending kept)
    ss_E = Decaps(pending.esk, ct_E)                                        else Malformed
    ss_I = Decaps(dk_static, ct_I)                                          else Malformed
    th = transcript(WG_I = self, WG_R = pending.WG_R, SPK_I = self, SPK_R = pending.SPK_R,
                    pending.init, ct_E, ct_I)
    psk, confirm', t_conf, t_ack = derive(ss_E, pending.ss_R, ss_I, th)
    require confirm' == resp[3413:3445] (constant time)                     else Auth (pending kept!)
    wipe pending (esk, ss_R, K_resp)
    return {sid, peer = WG_R, psk, t_conf, t_ack}
```

On any failure the pending state is **kept**: `sid` is visible on the wire, so a forged response
must not cancel the exchange (`core/keyx/keyx.go:433-441,469-526`).

### 5.4 Confirmation messages

- Conf = `0x13 ‖ 00 01 ‖ sid ‖ t_conf`; the responder accepts it iff it is 43 bytes and equal to
  that, in constant time (`core/keyx/keyx.go:528-547`).
- Ack = `0x14 ‖ 00 01 ‖ sid ‖ t_ack`; the initiator accepts it under the same rule.

### 5.5 Initiator: pre-check of a response (no KEM work)

```
precheck(pending, resp):
    return  resp has the form pending asked for and resp[1:3] == 00 01      # as the first line of §5.3
        AND resp[3:11] == pending.sid
        AND ( not pending.tagged
              OR ( pending.K_resp not wiped
                   AND resp[3445:3477] == resp_tag(pending.K_resp, resp[0:3445]) ) )    # constant time
```

(`PreCheck`, `checkTag`, `core/keyx/keyx.go:443-467`.) It says whether `resp` can be the answer
to `pending` as far as that shows without KEM work. What it refuses, `finish` refuses too. For
an exchange begun with an Init2 it costs one SHA-512 over the 3445-byte body (plus label and
length prefixes) and one HKDF, and only the responder the Init2 was made for can make a response
that passes; for an exchange begun with an Init it checks the form and the session id only.
Upstream's engine calls it for every response before it takes a check from the budgets of §7.4,
so that a response it refuses counts against nothing; it never waits for a `finish` at work on
the same pending exchange (the tag key has a lock of its own).

---

## 6. UDP framing ("SQ" frames) (normative)

### 6.1 Frame layout

Every message is split into fragments; each fragment travels in one **frame**, and a frame is one UDP
datagram, or one payload of a relay (§6.3). There are two kinds of frames:

- **version 1, in the clear**, described here. Every client accepts them from anyone, and sends them
  to a peer that does not list `pq-sealed-frames`;
- **version 2, sealed** for one peer (new in v0.5.19): layout, keys and checks in §6.4, who sends
  them and when in §7.11.

Both carry the same messages, cut by the same rules (below) except that the larger cut of a sealed
message is 1180 bytes, not 1200. How a message travels, that is the kind of its frames (sealed or in
the clear) and its cut (the larger or the smaller), is its **framing**
(`client/pq/seal.go:226-232,250-275`, `client/pq/pq.go:1462-1473`; upstream's code calls it `form`,
which here is only the Init/Init2 distinction of §3.5). A frame in the clear (`client/pq/frag.go:16-32`, `client/pq/seal.go:268-272`):

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | magic `0x53 0x51` (ASCII `SQ`) |
| 2 | 1 | frame version = `0x01` |
| 3 | 4 | message id: 4 random bytes, new for **every send of every message to every destination** |
| 7 | 1 | fragment index (0-based) |
| 8 | 1 | fragment count |
| 9 | ≤1200 | payload: bytes `[index·P, min((index+1)·P, len))` of the message, `P` = the fragment size |

There are two fragment sizes `P` in the clear:

- **`fragPayload` = 1100**: the cut every client sends and accepts (four fragments for an
  InitAuth, a Resp or a Resp2 under sx1).
- **`largeFragPayload` = 1200**: three fragments for an InitAuth, a Resp or a Resp2, one datagram fewer
  each way per rotation. Used only toward peers known to take it (§7.2); accepted from anyone.

| Message | Size | `P` = 1100: count, payload sizes, datagram sizes | `P` = 1200: count, payload sizes, datagram sizes |
|---|---|---|---|
| InitAuth (carrying an Init or an Init2) | 3486 | 4: 1100, 1100, 1100, 186 → 1109, 1109, 1109, 195 | 3: 1200, 1200, 1086 → 1209, 1209, 1095 |
| Resp | 3445 | 4: 1100, 1100, 1100, 145 → 1109, 1109, 1109, 154 | 3: 1200, 1200, 1045 → 1209, 1209, 1054 |
| Resp2 | 3477 | 4: 1100, 1100, 1100, 177 → 1109, 1109, 1109, 186 | 3: 1200, 1200, 1077 → 1209, 1209, 1086 |
| Conf / Ack | 43 | 1: 43 → 52 | 1: 43 → 52 |

Which framing a node **sends** (`client/pq/pq.go:131-138,151-158,1318-1325,1637-1644`; 1200 below is 1180
for a sealed message):

- **Init:** 1200 only for the **first attempt since the last completed exchange** (or the first
  attempt ever) toward a peer the daemon marked `LargeFragments` (§7.2: the map gives the peer
  the `pq-large-fragments` cap, or — when no peer in the map carries caps — shows the peer on
  v0.5.8 or later, by the version rule of §7.2). On the live network every peer carries the cap
  (§7.2). Every retry, every attempt forced by a peer's restart (§7.9), and every
  Init to an unmarked peer uses 1100. Sealed iff the peer's entry lists `pq-sealed-frames`, on every
  attempt, retries included (§7.11). An Init sent again because exchanges crossed (§7.3) goes in the
  framing it was first sent in.
- **Resp / Resp2:** the framing **its Init arrived in**, whatever the map says about the peer: an Init that
  came in three fragments is answered in three, one that came in four in four, one that came sealed
  is answered sealed. Copies of the Init that arrive on other paths get the response in the framing the
  copy that was answered first came in.
- **Conf / Ack:** always one fragment; the Conf sealed iff the response it answers came sealed, the
  Ack iff the Conf did (new in v0.5.19; `client/pq/pq.go:1798,1864,1905,1932,1984-1985`). A Conf sent
  again by the timer (§7.4) goes in the framing the response checked came in.

Requirements:

- A sender MUST cut a message at one fixed `P` of 1100 or 1200 as above, and SHOULD use 1200
  only toward peers marked as in §7.2 (or to answer an Init that came cut at 1200). A sender
  SHOULD send fragments in index order.
- A receiver MUST accept both cuts from any peer. Every client on the live network is given the
  `pq-large-fragments` cap (the master runs with `-withhold-from-old-clients`, `04` §5.5), so
  peers send it the 1200-byte cut.
- A responder SHOULD answer in the cut the Init came in (an upstream initiator accepts either cut).
  Which of the two messages it answers with, Resp or Resp2, is not a choice: §3.5. Nor is whether it
  answers sealed: §7.11.

Nothing relies on IP fragmentation. The largest datagram is, in bytes of UDP payload and, in brackets, as
an IPv6 packet (`client/pq/frag.go:24-29`, `client/pq/seal.go:56-60`; 07 §11.6):

| Largest frame | sent directly | as Data to a relay (77 bytes more) |
|---|---|---|
| in the clear, cut at 1200 | 1209 (1257) | 1286 (1334) |
| sealed, cut at 1180 (v0.5.19) | 1215 (1263) | 1292 (1340) |

Fragments are not
acknowledged or retransmitted individually: loss of any fragment loses the message, and recovery is
by the state-machine timers (§7).

### 6.2 Receiver / reassembly rules

(`client/pq/frag.go:170-394,439-463`, `client/pq/seal.go:234-248`, `client/pq/pq.go:1485-1529`)

These are the rules for frames in the clear. A sealed frame (`53 51 02`) is opened first; the fragment
in it then goes by steps 3 to 6 in a **table of its own**, with larger limits (§6.4). The two tables share
neither entries nor room, so no frame in the clear ever displaces or completes a sealed message.

1. Read with a 2048-byte buffer; normalize the source address (IPv4-mapped IPv6 → IPv4).
2. Drop unless `len ≥ 9`, bytes 0–2 are `53 51 01`, `1 ≤ count ≤ 4`, `index < count`, and the
   payload (bytes 9..end) is **not empty**. (4 = the count of an InitAuth cut at 1100,
   `validCount`, `client/pq/frag.go:460-463`.)
3. If `index == 0`: drop unless `count` is a count allowed for the message type in byte 9:
   type `0x07` → 4 or 3; type `0x12` → 4 or 3; type `0x16` → 4 or 3; types `0x13` and `0x14` → 1;
   **any other type (including `0x11`, `0x15` and the old network's 1–6) → never allowed** (`countOK`,
   `client/pq/frag.go:441-458`).
4. If `count == 1`: the payload is the complete message.
5. Otherwise drop a fragment whose payload is longer than 1200 bytes, and reassemble keyed by
   `(source address:port, message id)`:
   - Entries expire **10 s** after the first fragment (`reassemblyTTL`); expired entries are purged
     on each new fragment.
   - A **source** is what a message in assembly counts against. For a datagram from an
     **address and port a peer is known at** it is that address and port, by itself. A peer is
     known at: each of its map endpoints (`address : pq_port`), the address and port it last
     answered from directly (`lastDirect`), the address and port its latest authenticated message of the
     current exchange came from (`heard`, §7.8), and its relay address; only peers that have a
     `K_auth` (§3.4) count. For a frame delivered by a relay, and (v0.5.19) for one that came on
     WireGuard's direct path with a peer (§7.12), it is the virtual address and port that stands
     for that way to that peer (§6.3), taken whole. For any other datagram it is the sender's IPv4 address or
     IPv6 /64, whatever the port. At most **8** in-progress reassemblies per source
     (`maxFragsPerSrc`).
   - **Three pools** (two in v0.6.0-next, where a peer's address counted whatever the port):
     - *known*, **256** (`maxFrags`): the source is an address and port a peer is known at,
       a relay delivery, or WireGuard's path;
     - *near*, **128** (`maxNearFrags`): another port of an address a peer is known at, that is,
       the sender's IPv4 address or IPv6 /64 is that of a peer's map endpoint, of its
       `lastDirect` or of its relay address (the index of InitAuth's cheap lookup, §7.5). This
       is a peer behind a NAT that gave the exchange a port of its own, before its first message
       is through, and whoever else shares its address;
     - *unknown*, **128** (`maxUnknownFrags`): any other source.

     When a new key would exceed the per-source limit, that source's oldest entry is evicted;
     otherwise, when its pool is full, that pool's oldest entry is evicted. A source can thus
     push out only what sources of its own kind started, however many addresses it sends from,
     and what other senders behind a peer's address have in assembly does not take the room of
     the peer's own address and port
     (`client/pq/frag.go:45-64,66-111,237-310`, `client/pq/auth.go:159-232`). The pool and the
     source of an entry are fixed when its first fragment arrives.
   - A fragment whose count differs from the entry's count is ignored.
   - **A fragment for a place that is taken (changed in v0.5.18; `client/pq/frag.go:35-44,129-158,336-345`).**
     Fragments carry no authentication of their own; the message they make up does. If the
     payload is byte-identical to the one held for that index it is nothing new. If it
     **differs**, it is kept beside the first as an *alternative*, up to **2** alternatives per
     message in assembly (`maxAltFrags`; a third, or one already kept, is ignored); it completes
     nothing by itself. (Up to v0.5.17 the first fragment to come for an index was the only one
     kept: whoever saw a message's id could send one forged fragment ahead of the real one, the
     message then failed its check, and with that kept up no exchange completed.)
   - When every index is filled the entry leaves the table, and **every message its fragments
     make** is formed: the one of the fragments that came first, and one for each choice among
     the alternatives (two alternatives for the same index are never in one message), at most
     **4** in all (`maxCandidates`), each concatenated in index order; those whose first byte
     does not go with the count (step 3) are left out and do not count toward the 4. At most one
     of them is what the sender sent. **Order:** first the message of the fragments that came
     first; then, with the alternatives numbered as they arrived, the one with the first
     alternative, the one with the second, and the one with both (if they are for different
     indexes). Step 6 takes them one after another in this order
     (`client/pq/frag.go:351-394`, `client/pq/pq.go:1524-1527`).
   - **A fragment that comes late.** A completed entry that made at least one message is kept
     for **2 s** more (`lateTTL`), among the last **16** completed of its pool (`maxLate`),
     outside the table and its counts. A fragment that names the key of a kept entry **starts no
     new assembly**, whatever it carries (`client/pq/frag.go:262-278`):
     - with the entry's count, and different from the fragment the message has at that index and
       from the alternatives already kept: it is kept as an alternative (within the 2), and the
       messages that **use it** are formed, in the order above. This is for the real fragment
       that arrives after a forged one completed the message;
     - with the entry's count and equal to one of those: nothing. A **whole message sent again
       under the same id** is therefore not handled a second time, even if its sender meant it;
     - with **another count**: ignored.

     A receiver SHOULD keep to these three for the 2 s (upstream does so for a fragment that falls into
     the same pool as the entry did; one whose source has changed pools in between starts a new
     assembly). Upstream drops a kept entry only when 16
     newer ones of its pool have pushed it out, and until then goes on ignoring every fragment
     under its key, also after the 2 s (when nothing is kept as an alternative any more). A sender
     MUST therefore never use a message id again toward the same address, however long ago it
     was (§6.1: a new one for every send). An assembly that made no message is not kept: a
     later fragment under its key starts a new one. Messages of a single fragment (step 4) are
     not remembered at all; a Conf that comes twice is handled twice (§7.5).
6. Pass each message so formed to the handler (§7), each for its own check (the InitAuth MAC,
   a Resp2's tag, the transcript: whichever is the sender's passes, the others fail like any
   forged message, within the budgets of §7), together with whether it came in the larger cut
   (`count < ceil(len / 1100)`) and, for a sealed one, who sealed it (§6.4). Where there are several,
   the order decides only which of them takes a check from the budgets first. Exact length checks
   happen there (3445 bytes for type `0x12`, 3477 for type `0x16`, 43 for a Conf or an Ack; 3486 for
   an InitAuth, §3.4, whose inner message must be a valid 3461-byte Init or Init2). The
   receiver does not check where the fragment boundaries are: any split into the allowed count of
   non-empty fragments of at most 1200 bytes is accepted.

*(informative)* A failing socket read is retried after a pause that doubles from 10 ms to 1 s;
after 8 consecutive failures the daemon is told and starts the session over
(`client/pq/pq.go:1475-1521`, `client/daemon/wiring.go:471`).

### 6.3 Transports

There are three ways for a frame, of either kind (§6.1):

- **Direct UDP:** from the PQ socket bound to `[::]:(wg_port + 1)` (`client/daemon/wiring.go:214`)
  to a peer's `(address from peer.endpoints) : peer.pq_port` (`client/daemon/apply.go:149-159`).
  Replies go to the source address:port of the request.
- **Relay (`ChannelPQ` = 2):** each SQ frame is carried as the payload of one relay data frame on
  channel 2 (`core/relayproto/relayproto.go:82`; frame format in `07-relay-protocol.md`). Inside the
  client a relayed peer's PQ address is the virtual address `fd73:7562:7370::<n>` port **2**
  (`client/relaynet/paths.go:79-93,288-302`); frames delivered by a relay on channel 2 from peer key
  `src` are injected as if received from that virtual address (`client/daemon/wiring.go:363-366`),
  so answers to them go back via the relay. Deliveries from keys that are not current peers are
  dropped before that (`client/daemon/wiring.go:295-297`, `07` §11.6). Sending to a virtual
  address uses the peer's current relay (`paths.RelayFor`); if no relay is usable the frame is
  silently dropped (`client/daemon/wiring.go:429-444`). The virtual address never appears on
  the wire. The relay hop itself is authenticated (relayproto version 2, `07` §3).
- **WireGuard's direct path (new in v0.5.19):** while WireGuard has a direct path with the peer, the
  frame goes as a UDP datagram **from this node's WireGuard port to the address and port the
  peer's WireGuard is at**, and is taken there from exactly that address. What the capability
  `pq-wg-port` says, when there is such a path, and what is done with a frame that comes there is
  §7.12. Inside the client this way to a peer is the virtual address `fd73:7562:7370::<n>` port
  **3** (`client/relaynet/paths.go:79-93,319-325`, `client/daemon/wiring.go:434-439,451-460`), as
  local as the relay's.
- Both datapaths (kernel and userspace) use the same PQ socket and the same relay path; the third
  way needs a WireGuard socket that is the client's own, so only the userspace datapath has it.
  While this node sends its internet traffic through an exit node, the PQ socket is pinned to the
  physical interface so its datagrams don't enter the tunnel (`client/pq/pq.go:409`,
  `client/bypass`; `05` §12), and so is the userspace WireGuard socket (07 §11.9).

A from-scratch client MUST accept SQ frames on its `pq_port` and on relay channel 2, and on its
WireGuard port if it lists `pq-wg-port`. It MUST
answer each request on the way it arrived on (direct → same source address; relay → relay,
to the source peer key; WireGuard's path → WireGuard's path, §7.12). An initiator sends the **same** InitAuth bytes over every path
it tries (§7.4); a responder answers each authenticated copy on its own path, once per source
(§7.5). What a node sends through a relay is limited per peer (§7.8).

### 6.4 Sealed frames (version 2, new in v0.5.19)

A frame of §6.1 shows whoever sees it what it carries (message type, session id, the initiator's
encapsulations), and only the message it is part of is authenticated, once it is whole. A **sealed
frame** is made for one peer: it shows its length, a version and 16 bytes that look random, and each
fragment is known to be the peer's before it is put together with others. What the fragments make up
is the **same message** as in the clear (InitAuth, Resp, Resp2, Conf, Ack: §3), checked in the same
way: sealing adds nothing to what the PSK rests on. The peer capability `pq-sealed-frames` says who
opens sealed frames; who sends them and when is §7.11. Source: `client/pq/seal.go:22-74`.

**Layout.**

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | magic `0x53 0x51` (ASCII `SQ`) |
| 2 | 1 | frame version = `0x02` |
| 3 | 11 | message id: 11 random bytes, new for **every send of every message to every destination**, the same in every fragment of that send |
| 14 | 1 | `index << 4 \| count`: the fragment index (0-based) in the high four bits, the fragment count in the low four |
| 15 | 4 | hint (below) |
| 19 | n + 16 | ChaCha20-Poly1305 of the fragment (n bytes of ciphertext, then the 16-byte tag) |

Bytes 3–14 together are the **nonce** (12 bytes). The overhead is 35 bytes (`sealedOverhead`,
`client/pq/seal.go:52-55`), against 9 in the clear.

**Keys** (`client/pq/seal.go:91-134`). Each pair of nodes derives 128 bytes from the X25519 secret of
their WireGuard keys, the secret `K_auth` of an InitAuth comes from as well (§3.4):

```
ss   = X25519(own WireGuard private key, peer's WireGuard public key)        32 bytes
lo, hi = the two WireGuard public keys, lo the lower one, compared as byte strings (memcmp)
okm  = HKDF-SHA256(secret = ss, salt = lo ‖ hi, info = "subspace-pq-frames", length = 128)

okm[  0: 32]   AEAD key, frames sent by the node whose key is lo
okm[ 32: 64]   hint key, frames sent by the node whose key is lo
okm[ 64: 96]   AEAD key, frames sent by the node whose key is hi
okm[ 96:128]   hint key, frames sent by the node whose key is hi
```

HKDF is extract-then-expand (RFC 5869) with SHA-256; `info` is the 18 ASCII bytes without a
terminator. The keys do not change while the two WireGuard keys don't; an implementation SHOULD
derive them once per peer. Because each direction has its own keys, a frame that comes back to its
sender opens for nobody. If the X25519 output is all zeros (a public key of low order), the pair has
no such keys, and no `K_auth` either: no exchange with that peer takes place.

**Sealing a fragment** (`client/pq/seal.go:136-162`):

```
nonce  = id(11) ‖ byte(index << 4 | count)
hint   = the first 4 bytes of AES-256-ECB(hint key of the sender, nonce ‖ 00 00 00 00)      one block
header = "SQ" ‖ 02 ‖ nonce ‖ hint                                                          19 bytes
frame  = header ‖ ChaCha20-Poly1305(key = AEAD key of the sender, nonce, aad = header, plaintext = fragment)
```

All 19 bytes of the header are authenticated. The hint protects nothing: it lets a receiver that has
many peers find whose frame it is at the cost of one AES block per peer. The message id MUST come
from a cryptographic random generator and MUST be new for each send: the nonce is the id and one
byte, so two messages sent under one id would use a nonce twice.

**Cut.** A sealed message is cut at `P` = **1180** or `P` = **1100**
(`client/pq/seal.go:56-60,250-275`):

| Message | Size | `P` = 1100: payload sizes → datagram sizes | `P` = 1180: payload sizes → datagram sizes |
|---|---|---|---|
| InitAuth | 3486 | 1100, 1100, 1100, 186 → 1135, 1135, 1135, 221 | 1180, 1180, 1126 → 1215, 1215, 1161 |
| Resp | 3445 | 1100, 1100, 1100, 145 → 1135, 1135, 1135, 180 | 1180, 1180, 1085 → 1215, 1215, 1120 |
| Resp2 | 3477 | 1100, 1100, 1100, 177 → 1135, 1135, 1135, 212 | 1180, 1180, 1117 → 1215, 1215, 1152 |
| Conf / Ack | 43 | 43 → 78 | 43 → 78 |

1180 takes the place 1200 has in the clear (§6.1): the first attempt toward a peer marked
`LargeFragments`, and the answer to a message that came in the larger cut. The largest datagram is
1215 bytes of UDP payload, 1263 as an IPv6 packet.

**Receiving** (`client/pq/seal.go:171-248`). A receiver that lists the capability MUST, for a
datagram that begins `53 51 02`:

1. drop it unless `35 < len ≤ 35 + 1200` (a fragment is never empty, and a payload may be up to 1200
   bytes long although upstream cuts at no more than 1180);
2. take index and count from byte 14 and drop it unless `1 ≤ count ≤ 4` and `index < count`;
3. find the sender: for a candidate peer, compute the hint with the key of **that peer's** direction
   and compare it with bytes 15–18; if it is equal, open the AEAD with that peer's key; the peer
   whose AEAD opens is the sender. A hint that matches and an AEAD that doesn't open means nothing
   (a hint is 32 bits): go on with the next peer. Upstream tries the peers it expects at the source
   address first (their map endpoints, last direct address, relay address and WireGuard path, up to
   8 per address) without any budget, then all peers, under a budget of **2,000,000 hint comparisons
   a second, 500,000 at once**, over all sources (a search costs as many as there are peers;
   `client/pq/seal.go:61-66,201-224`). An implementation MUST bound this search in some way and
   SHOULD try the expected peers first, so that junk can't use up what the peers' own frames need;
4. drop it if nobody's AEAD opens. The datagram MUST NOT be tried as a frame in the clear;
5. reassemble the opened fragments in a table **apart** from that of §6.2, keyed by `(source
   address:port, sender's key, 11-byte id)`, by the rules of §6.2 steps 3 to 5 with these limits:
   **128** messages in assembly per source, **512** from addresses and ports a peer is known at,
   **256** from other ports of an address a peer is known at, **256** from anywhere else
   (`client/pq/seal.go:67-73`, `client/pq/pq.go:416-419`). A **source** here is one of §6.2
   **together with the peer that sealed the frame** (v0.5.21; `client/pq/frag.go:102-111,242-249`):
   when a source is over its 128, only messages of the same sender make room, so what one peer sends
   never pushes out a half-built message of another behind the same address. (An address that sends
   sealed frames of several peers thus counts as several sources; two of those can fill the pool for
   unknown addresses.) A receiver SHOULD count this way. (A second, different fragment for one place
   can't be made by anybody but the sender, so there is at most one message per assembly in
   practice.) Everything else of §6.2 holds here too, the time a message may take and the 16
   completed messages remembered per pool included;
6. hand the message on together with **who sealed it** and that it came sealed. An InitAuth is then
   checked against `K_auth` of that one peer only: if its MAC is not that peer's, it is dropped, and
   no search budget is touched (`client/pq/auth.go:347-368,382-385`). Every other check is that of a
   message in the clear (§7). Upstream does not compare who sealed a Resp, Resp2, Conf or Ack with
   the peer of the exchange it names: the message's own check says whose it is. An implementation
   MAY drop one sealed by anybody else.

A frame that finds the hint budget spent is dropped like one that opens for nobody; the expected
peers are tried first and cost none of it.

A client that does not list the capability drops version-2 frames like any unknown version; upstream
clients up to v0.5.18 do.

A recorded sealed frame can be sent again by whoever saw it. It then is a copy of the message,
treated as copies of a message in the clear are (§7.5, §7.8): the AEAD has no replay window of its
own.

Test vectors: [`vectors/sealed/`](vectors/sealed/), described in §9.

---

## 7. Protocol engine (normative behavior of v0.6.0)

### 7.1 Constants

(`client/pq/pq.go:46-118`, `client/pq/auth.go:24-58,259-272`, `client/pq/frag.go:18-64`, `client/pq/seal.go:51-74`,
`client/pq/budget.go:33-49,123-126`)

| Name | Value | Meaning |
|---|---|---|
| `Rotate` | **30 s** (`keyx.Rotate`) | the designated initiator re-runs the exchange when the PSK is this old |
| `lateStart` | 8 s | the other side starts the rotation itself when the PSK is `Rotate + lateStart` = 38 s old |
| `leadBy` | 2 s | how long before the rotation time the side with the higher key starts it, where it leads (§7.3; new in v0.6.0) |
| `RetryEvery` | 5 s | spacing of the first attempts to a peer that doesn't answer |
| `quickRetries` | 3 | attempts at `RetryEvery` before the wait doubles |
| `maxRetryEvery` | 5 min | ceiling of the doubled wait |
| `kickWait` | 1.5 s | spacing kept after a kick (§7.9) instead of the backoff |
| `MaxPSKAge` | **150 s** (`keyx.MaxAge`, five rotations) | PSK this old without renewal → fail closed (random PSK, sessions ended) |
| `pendingTTL` | 10 s | initiator forgets a pending Init after this |
| `confirmTTL` | 10 s | responder forgets an unconfirmed Resp, a sent Ack, and stops answering copies of an Init after this; from this age on, sleep counted, a Conf (since the Init was answered) or an Ack (since the first Conf) installs nothing (v0.5.21; §7.4, §7.5) |
| `lateResp` | 5 s | after an exchange of this node's own completed: how long a copy of its response that comes by a direct way still says that this way works (§7.4; new in v0.5.19) |
| `confResend` | 1 s | initiator resends Conf at this interval |
| `confTries` | 5 | total Conf transmissions before giving up |
| `minInitInterval` | 1 s | responder accepts at most one new InitAuth per peer per second (checked before any KEM work); one dated from 2 min before to 10 s after the responder's time doesn't wait for one that was not (v0.5.21; the 10 s since v0.5.22; §7.5) |
| `answerWait` | 4 s | after accepting a peer's Init, an exchange of one's own waits this long (§7.3) |
| `yieldWait` | 14 s (`pendingTTL + answerWait`) | after making way for the peer's exchange, the designated side starts none of its own for this long (§7.10.3; new) |
| `waitOut` | 11 s (`pendingTTL` + 1 s) | toward a lower-key peer without `pq-resp-tag`: after an attempt that went out into an exchange of the peer's, the next waits until the peer has sent no Init for this long (§7.10.4; new) |
| `maxInitSkew` | 2 min | an InitAuth whose `ts` is further than this from the responder's time (the mesh's, 03 §5.10) is *skewed*: it is still taken once the peer has an Init taken in this run (§7.5), counts toward the clock warning, and decides when a replay mark set by a clock that was ahead is dropped (changed in v0.5.17: before, a skewed InitAuth was always refused). A remembered time that was ahead is kept until it is this old (§7.14) |
| `firstContactSkew` | 1 h | the first InitAuth taken from a peer since the responder started (or since the peer was added) must be within ±1 h of the responder's time (new in v0.5.17) |
| `takenWindow` | 2 min 5 s | the replay mark of a peer stops counting as such, and joins the times remembered one by one, once it is more than this ahead of the responder's time (§7.5; new in v0.5.21, 2 min before) |
| `Well` / `most` | 10 s / 256 | an InitAuth whose `ts` is further ahead of the responder's time than this is *well ahead*: it doesn't move the replay mark, and its time is remembered by itself / how many such times are kept per peer (§7.14; new in v0.5.22; `core/ahead/ahead.go:21-30`) |
| `sentWindow` | 2 min 10 s | the last `ts` sent is left behind once it is more than this ahead of the sender's time (§3.4; new in v0.5.21) |
| `maxTargets` | 4 | addresses one attempt goes to |
| `maxConfTargets` | 4 | addresses the Conf goes to |
| `maxCopies` | 8 | other paths on which a copy of one Init is answered, each once |
| `maxUnlisted` | 2 | of those places, how many may be addresses the peer is not known at |
| `maxReAcks` / `maxOtherReAcks` | 8 / 2 | repeats of a finished exchange's Ack: to where its Conf came from or an address the peer is known at / to anywhere else |
| `relayRespBurst`, `relayAckBurst`, `relayInitBurst`, `relayEvery` | 3, 3, 4, 10 s | per-peer budgets for what goes through a relay (§7.8) |
| `trialsPerSource` / `trialBurst` | 4 /s, burst 8 | full scans for an InitAuth's sender, per source (§7.5) |
| `trialsTotal` / `trialTotalBurst` | 32 /s, burst 64 | the same in total; at most 1024 sources are tracked |
| `maxKnownPerSource` | 8 | peers remembered per source address for the cheap lookup |
| `reassemblyTTL` | 10 s | fragment reassembly lifetime |
| `maxAltFrags` / `maxCandidates` | 2 / 4 | different fragments kept beside the first for places already taken, per message in assembly / messages formed from one assembly (§6.2; new in v0.5.18) |
| `lateTTL` / `maxLate` | 2 s / 16 | how long a completed assembly is kept for a fragment that comes late / how many per pool (§6.2; new in v0.5.18) |
| `maxFragsPerSrc` / `maxFrags` / `maxNearFrags` / `maxUnknownFrags` | 8 / 256 / 128 / 128 | reassemblies in progress of messages in the clear, per source / from addresses and ports peers are known at / from other ports of those addresses / from any other source (§6.2) |
| `maxSealedPerSrc` / `maxSealedKnown` / `maxSealedOther` | 128 / 512 / 256 | the same for sealed messages: per source and sender (per source before v0.5.21) / from addresses and ports peers are known at / from other ports of those addresses, and as many again from any other source (§6.4; new in v0.5.19) |
| `fragPayload` / `largeFragPayload` / `sealedFragPayload` | 1100 / 1200 / 1180 | the smaller cut / the larger cut in the clear / the larger cut of a sealed message (§6.1, §6.4; the last is new in v0.5.19) |
| `hintTries` / `hintBurst` | 2,000,000 /s, 500,000 at once | hint comparisons for sealed frames whose sender isn't among the peers expected at their source address (§6.4; new in v0.5.19) |
| `respListedBurst` / `respListedRate` | 8, 2 /s | Resp checks per peer for responses from an address the peer is known at, or through a relay (§7.4). All three response budgets count only responses that passed the pre-check of §5.5 |
| `respAllBurst` / `respAllRate` | **400, 200 /s** | the same checks counted across **all peers together** (new in v0.6.0-next, §7.4) |
| `respOtherBurst` / `respOtherRate` | 4, 1 /s | Resp checks per peer for responses from anywhere else; these also need a token from the per-source (4 /s, burst 8) and overall (32 /s, burst 64) budgets of the trial MACs (§7.4) |
| `maxLaneJobs` | 2 | messages per peer, and (v0.6.0) of those that a relay brought and the others each, waiting for the engine's worker; more are dropped (§7.5): an InitAuth to answer, a Resp to check, and (v0.5.19) a Conf or an Ack that came on WireGuard's path or (v0.6.0) through a relay |

There is no budget for unauthenticated Inits (none is handled) and no fixed tick: the engine
wakes only when something is due (`client/pq/pq.go:1164-1211`).

**Ages count sleep, not clock steps (changed in v0.5.17).** Every age above (PSK age, time
since the last attempt, since the last Init, TTLs) is `Elapsed(now, then)`
(`core/wireguard/noise.go:54-76`, `core/wireguard/clock.go:12-131`, `client/pq/pq.go:430-435`):

```
d    = monotonic difference            # stops while the system sleeps (Linux, macOS)
wall = wall-clock difference           # counts sleep, but can be set
if d >= wall:            age = d
elif the boot clock is readable:
    age = min(wall, d + slept(then, now))   # slept: sleep the boot clock saw in between
else:                    age = wall
```

`slept` is the growth, between the two instants, of *boot clock − monotonic clock*:
`CLOCK_BOOTTIME − CLOCK_MONOTONIC` on Linux; on macOS the wall clock less `kern.boottime`
(which the kernel moves along with the wall clock when it is set) less the monotonic time since
start (`core/wireguard/clock_linux.go:12-31`, `core/wireguard/clock_darwin.go:12-31`). Upstream
reads it at most once a second while the two clocks run along, and logs each growth of at least
1 s with when it was seen (up to 256 entries, the first kept), so the sleep between any two
instants is known; it errs long, never short. On every other system upstream reads no boot clock
(`core/wireguard/clock_other.go`) and takes the wall clock as it is, as v0.5.16 did everywhere.
A time without a monotonic reading (one read back from storage) is also judged by the wall clock
alone.

So after a suspend, PSKs are as old as the sleep makes them; a wall clock **set forward**
(by hand, or by whoever answers the system's unauthenticated NTP) no longer ages them, where a
boot clock is read; set back, it cannot make one look younger than the monotonic clock says.
At v0.5.16 a wall clock stepped forward aged every key at once and the node failed closed with
every peer within a minute.

A client MUST count sleep in every age above. It SHOULD NOT let a wall clock step age a key
beyond what the system's sleep explains, where the system offers a clock that counts sleep and
cannot be set. (On Windows, for instance, Go's monotonic clock is the interrupt time, which
already counts sleep, so `d` alone is right there; informative.)

**Ages are not dates.** An age is a difference on this node's own clocks, and no message carries
one. The time an InitAuth carries is a date, by the clock that the nodes share (03 §5.10), and the
two are not mixed: a correction of the mesh's time ages no PSK and ends no exchange, and in the
pseudocode below `now` and `age()` are the former, and `T` is the latter.

**A device that sleeps longer than 150 s** (a phone, a closed laptop) therefore wakes with every
PSK past its lifetime: each is replaced by a random one and the peer's WireGuard sessions are
ended (§7.6), and nothing flows to any peer until a new exchange with it has completed. With the
10-minute lifetime of v0.5.x this was rare; with 150 s it is the normal case for such a device.
It is the required behavior, not a fault: a client MUST NOT keep a PSK alive across sleep to
avoid it. What keeps the gap short is starting the overdue exchanges at once on wake (upstream:
the kick of 05 §11.1, item 5) rather than at the next timer; the first packets wait in the
WireGuard queue meanwhile (05 §7.1). A peer of such a device sees the same from its side: its
own PSK for the sleeper also fails closed after 150 s, and it answers the sleeper's Init when it
comes.

### 7.2 Peer set and fragment size

The PQ peer set is rebuilt with each NetMap (`client/daemon/apply.go:359-450,527`); it is empty
when the lease has expired or the node is quarantined (`client/daemon/apply.go:252-253`). Per peer:

- `WG` = `wg_pubkey`, `SPK` = `mlkem_static_pubkey` (restored from the client's own copy when the
  map carried only `mlkem_static_sha256`, §1); a 1701-byte sx1 KEM key (§2.4).
- `Endpoints` = `[e.addr : pq_port for e in usable endpoints] + [virtual relay PQ address]`
  (`client/daemon/apply.go:149-159,414,445`): direct candidates first, the relay path
  **last**. No direct entries if `pq_port == 0` or the peer has
  no endpoints. "Usable" drops endpoints with a zone, port 0, unspecified, multicast, loopback
  or link-local addresses, and addresses inside the mesh ranges, the relay path prefix `fd73:7562:7370::/48`, `0.0.0.0/8` and `255.255.255.255`
  (`client/daemon/daemon.go:915-947`; `05` §5.5).
- **Peers that share a mesh address** with another peer or with this node are left
  out of the PQ peer set as of the WireGuard one (`05` §5.1); any PSK they had is forgotten as
  for a removed peer.
- **Reply-only peers:** a peer this node may not open connections to (`may_open` false)
  can come with keys and mesh addresses only: no endpoints, no `pq_port`, no `client_version`
  (`04` §5.2). Its only PQ address is then the relay path until one of its own authenticated
  messages shows where it is (§7.8). The master gives such a bare entry the
  `pq-large-fragments` cap (below).
- **An exit peer** (`peers[].exit`, `04` §5) is a peer like any other here: the exchange runs
  with it whether or not this node uses it as its exit.
- **Exchange: no selection.** Every peer gets the one exchange of §1, with the Init wrapped in
  InitAuth, whatever its `client_version`. `Peer.AuthInit` still exists in the code but is not
  read (`client/pq/pq.go:125-130`). The exchange has two forms (next item).
- **Form of the exchange (`RespTag`, new):** `RespTag = "pq-resp-tag" ∈ peer.caps`, read from the
  applied map and from nothing else: not from `client_version`, and whether or not the map is
  caps-aware in the sense below (`peerLists`, `client/daemon/apply.go:132-138,436-443`). Every
  exchange this node starts with a peer that has `RespTag` begins with an Init2, and with any
  other peer with an Init (§7.10.2). How the cap gets into the map is in §7.10.1.
- **Kind of frame (`Sealed`, new in v0.5.19):** `Sealed = "pq-sealed-frames" ∈ peer.caps`, read in the
  same way and from nothing else (`client/daemon/apply.go:444`). Everything this node starts with
  such a peer goes in sealed frames (§6.4, §7.11).
- **WireGuard's path (`WGPath`, `WGPort`, new in v0.5.19; userspace datapath only):** `WGPath` is the
  virtual address that stands for WireGuard's direct path with the peer (§6.3), and
  `WGPort = "pq-wg-port" ∈ peer.caps`: an exchange is **started** there with a peer that has it, and
  with one that has not only while that path is the peer's `lastDirect`, that is, while the peer was
  itself last heard there (§7.8). (`client/daemon/apply.go:439-448`; §7.12.) On the kernel datapath
  neither is set.
- **Fragment size (exact rule)** (`client/daemon/apply.go:95-130,418,442`;
  `core/release/release.go:280-359`):
  - **caps-aware map** (some peer in the map has a non-empty `caps`, `04` §5.5; any cap counts,
    `pq-resp-tag`, `pq-sealed-frames` and `pq-wg-port` included):
    `LargeFragments = "pq-large-fragments" ∈ peer.caps`. A peer without that cap gets the 1100-byte
    cut whatever its `client_version`.
  - **otherwise** (no peer has caps): `LargeFragments = Since(client_version, "v0.5.8")`: the
    peer's version is v0.5.8, a later release, or a build made after either. Exactly: the whole
    string matches

    ```
    ^v(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:-(\d{1,9})-g[0-9a-f]{4,40})?(-dirty)?$
    ```

    (X, Y, Z, N and the last group), and `(X, Y, Z, N, D) ≥ (0, 5, 8, 0, 0)`, compared as numbers from
    the left, with N = 0 where the part `-N-g…` is absent and D = 1 with `-dirty`, else 0. So
    `v0.5.8`, `v0.5.8-dirty`, `v0.5.16`, `v0.5.16-2-g0123abc`, `v0.5.16-dirty` and `v1.0.0` → 1200;
    `v0.5.7`, `v0.5.7-9-g0123abc`, `""`, `dev`, a bare hash, `v0.5.16-rc1` and every other string →
    1100. (This is the rule since v0.5.17; before, a build after a release counted as older than
    every release. The same function decides which peers are sent punch calls, 07 §10.2.)

  The master gives a peer's entry both of the caps `pq-large-fragments` and `punch2` in any of
  three cases: it runs with `-withhold-from-old-clients` (then **every** entry has them); or
  the node the map is for and the peer have both reported a session token (`instance`) to this
  master (the condition under which a reply-only peer's entry may be a bare one); or the peer
  has reported a session token and a `client_version` that is v0.5.8 or later by the rule above.
  Otherwise it gives
  neither (`master/coord/netmap.go:148-154,194-195,216,352-367,418-422`). `pq-resp-tag`,
  `pq-sealed-frames` and `pq-wg-port` are added to an entry on other grounds: only on the peer's own
  word (§7.10.1, §7.11, §7.12). **The live deployment runs the master with
  `-withhold-from-old-clients`** (`deploy/next/install-master.sh:200`), so every peer in every map
  carries both caps and the first Init of an exchange goes cut at 1200 (three fragments).
  A release client reports the tag its build is stamped with as `client_version`, `v0.6.0` for
  this release (`scripts/release.sh:171,190`). A build made from an untagged commit
  reports a `git describe` string (`scripts/deploy-next.sh:89`), which the rule places after the
  release it was built on. **Changed in v0.5.22:** the master passes a peer's `client_version` on only if
  it has the form above (`master/coord/netmap.go:208,408-416`); for any other word (`dev`, a name of
  one's own) the entry has no version, which the rule above and that of §7.9 treat as unknown. The same caps decide whether relay hole
  punching uses Punch2 toward the peer (`07` §3.14 and §10.1). (Punch calls, new in v0.5.16, go
  by `client_version`, v0.5.16 or later by the same rule, and not by a cap: 07 §10.2.)
- **Interop note (a cap the peer can't honour):** the cap only decides how a first Init is cut;
  every client of this network accepts both cuts, so a wrong cap costs nothing. A client that could not
  take the 1200-byte cut would lose each first Init and complete on the retry 5 s later, in the
  1100-byte cut; on the live network such a client MUST NOT be used.

Peer-set updates keep per-peer state (`client/pq/pq.go:462-511`); new caps are used from the next
attempt on. New `Endpoints` for a known
peer reset its retry backoff (§7.4). If a peer's `SPK` changes, every exchange in progress with it
is dropped, its PSK is forgotten, work in flight for the old key is discarded when it finishes, and
a random PSK is installed at once (fail closed, §7.6). Removed peers are forgotten.

### 7.3 Who initiates (tie-break)

`designated(peer) = (bytes.Compare(WG_self, WG_peer) < 0)`: the node with the lexicographically
**lower** 32-byte WireGuard public key (unsigned bytewise comparison) is the designated initiator
(`client/pq/pq.go:794-796`).

When an attempt to a peer is made (`attemptIn`, `client/pq/pq.go:1100-1151`):

```
never while:  confirming (Conf outstanding)
              OR the peer has no K_auth (§3.4)
              OR the peer has no address at all (no Endpoints, no lastDirect, no viaRelay)
due_in  = 0                                   if no current PSK, or a renewal was asked for (§7.9)
        = Rotate − age(PSK)                   if designated
        = Rotate − leadBy − age(PSK)          if not designated, but leading  # 28 s; v0.6.0, below
        = Rotate + lateStart − age(PSK)       otherwise                      # 38 s
retry_in = retryWait(tries) − age(lastAttempt)          # §7.4; kickWait instead if kicked (§7.9)
wait    = max(due_in, retry_in)
if the peer's own Init was accepted less than answerWait (4 s) ago, our own exchange doesn't
   take precedence (below), and no answered Init of the peer's has waited ≥ 4 s for its Conf:
        wait = max(wait, 4 s − age(that Init))
if this node made way for the peer less than yieldWait (14 s) ago (§7.10.3):
        wait = max(wait, 14 s − age(making way))
if the last attempt went out into an exchange of the peer's, and one made now would too (§7.10.4):
        wait = max(wait, 11 s − age(the peer's last accepted Init))
attempt when wait ≤ 0                          # or, on the designated side, make way instead (§7.10.3)
```

So both sides initiate while they have no PSK. The designated side rotates at 30 s; **the other
side rotates too, 8 s late (at 38 s)**, which keeps a pair rotating when the designated side's
Init cannot reach the peer. The 4 s hold keeps a node from starting an exchange of its own while the peer's,
which it just answered, is about to complete.

**Leading (new in v0.6.0; `leads`, `client/pq/pq.go:1061-1071`).** Often only one of two nodes can reach the other: one has a
public address, and the other's NAT lets in answers but no Init. If the reachable one holds the lower key, every exchange it
starts needs the relay. So when an exchange completes, the side with the higher key decides whether the next rotation is its
to start:

```
lead = (I started this exchange) == (it taught a direct address, lastDirect)
       AND WireGuard's packets with the peer go directly now (§7.9, SetLive)
       AND NOT designated(peer)
       AND NOT (the peer lists pq-wg-port and WireGuard has a direct path with it)
```

that is, after an exchange of the peer's that needed the relay, and for as long as its own find a direct way. A late response
(§7.4) that teaches a direct address decides it anew. Leading, it starts at **28 s**, so that its Init is there before the
other side's own is due. Nothing on the wire says so, and the designated side needs to know nothing of it: it answers an Init
at any time (§7.9), and a new PSK puts its own rotation off. A client MAY leave this out; its pairs then rotate through the
relay in that case.

**Simultaneous initiation.** A node's **own exchange takes precedence** while it is the
designated initiator **and** its exchange is in flight: an Init is pending **or a Conf is
outstanding** (`ownWins`, `client/pq/pq.go:801-803`). While that holds, the node:

- does **not answer** the peer's Init or Init2 (`client/pq/pq.go:1658-1671,1690-1700`) nor copies of it
  (`client/pq/pq.go:1608-1615`);
- does **not accept** the peer's Conf for an Init it answered before its own exchange started:
  the awaiting entry is dropped, nothing is installed and no Ack is sent
  (`client/pq/pq.go:1826-1835`);
- **remembers that it refused** (a new Init of the peer's left unanswered, or such a Conf
  dropped; not a copy), for §7.10.3;
- **sends its own Init again to where the peer's Init came from** (and, once it holds a checked
  Resp, its Conf), once per address per exchange, subject to the limits of §7.5 (`admit`) and
  §7.8 (`crossed`, `client/pq/pq.go:1582-1593`). The peer's Init is often what opens the
  NAT mapping for it.

The non-designated side answers the designated side's Init even while its own is pending. When it
then accepts that exchange's Conf it discards **all** of its own unfinished exchange, pending
Init and outstanding Conf alike, so a late Ack cannot put its own PSK back
(`client/pq/pq.go:1836-1843`). When a node's own exchange completes (valid Ack), it drops every
Init of the peer's it answered meanwhile (`client/pq/pq.go:2027-2032`). Both ends therefore end
with the PSK of the designated side's exchange, unless that side made way (below).

**Precedence belongs to an exchange in flight, not to the side with the lower key (changed).**
In v0.6.0-next the designated side's retry took the precedence over from the attempt before it,
so a pair in which only the higher key's Init could be answered completed no exchange for as
long as the designated side kept trying. Now a designated side whose exchange has
drawn no response by the time its next attempt is due, and that refused the peer for it
meanwhile, **makes way**: it drops that exchange, starts none of its own for 14 s, and answers
the peer's next Init (§7.10.3). Its exchange is dropped before the peer's is answered, so the
two still never both complete.

### 7.4 Initiator state machine

Per peer state: `pending` (Init sent; the InitAuth's bytes and the framing they were sent in, §6.1,
are kept), `confirming` (Conf outstanding; the checked Resp, the framing it came in, the addresses
the Conf goes to and, as `confAt`, when the first Conf went out are kept), `pskAt`, `lastAttempt`,
`tries` (attempts since the peer last showed itself), `sinceOK` (attempts since the last completed
exchange), `lastDirect`, `viaRelay`, `heard` (§7.8), `failedAt`; `refused`, `yieldedAt`,
`crossTried` (§7.10.3, §7.10.4); and (v0.5.19) `done`, the `sid` of this node's own exchange that
completed last with the SHA-256 of the response it took.

```
retryWait(tries) = 5 s                              if tries ≤ 3
                 = min(5 s · 2^(tries−3), 5 min)    otherwise

when due (the engine sleeps until then), for each peer:
    if pskAt set and age(PSK) ≥ MaxPSKAge:              # fail closed
        pskAt = none; failedAt = now; install(random PSK, rekey=false); end the peer's WG sessions
    if pending and age(pending) ≥ pendingTTL: wipe pending; refused = false
    if confirming and age(confSent) ≥ 1 s:
        if confCount ≥ 5 or age(confAt) ≥ 10 s:              # the second: after a sleep (v0.5.21)
            wipe confirming; refused = false                 # next attempt starts over, at once (§7.10.3)
        else: resend Conf to every address in confTo, in confFraming; confSent = now; confCount += 1
    if an attempt is due (§7.3):
        if refused was set when this pass began, and no Conf was given up in it (§7.10.3):
            make way: wipe pending; refused = false; yieldedAt = now; no attempt; next peer
        targets = (§7.8), minus a relay path whose budget is spent
        large   = peer.LargeFragments and sinceOK == 0
        crossTried = (§7.10.4)
        lastAttempt = now; kicked = false; tries += 1; sinceOK += 1
        if targets is empty: no Init this time (the attempt still counts)
        init = peer.RespTag ? Initiate2(...) : Initiate(...)     # §7.2; every attempt, retries too
        ts   = the time for an Init (§3.4)                       # v0.5.21: by the mesh's time
        msg  = 0x07 ‖ u64be(ts) ‖ HMAC(K_auth, WG_self ‖ u64be(ts) ‖ init)[:16] ‖ init
        replace pending with the new one (old one wiped); pendingAt = now; refused = false
        framing = sealed for the peer iff peer.Sealed (§7.11);                # v0.5.19
                  cut at (1180 if sealed else 1200) if large, else at 1100
        send msg to each target in that framing                      # the same message to each

on Resp (type 0x12, 3445 B) or Resp2 (type 0x16, 3477 B) whose sid matches some peer's pending,
   age(pending) < pendingTTL (10 s; checked here since v0.6.0, timers don't run during a sleep):
    if not precheck(pending, msg) (§5.5): drop; no budget is touched; pending kept
    wait until no other response of this peer's is being checked                   # v0.5.19: in turn
    if pending is no longer the exchange msg answers: look at msg anew from the top
        # it is now a copy (next rule), a late one (the one after), or nobody's
    if no Resp check budget for (peer, source) (below): drop unchecked
    c = Finish(pending, msg)        on error: ignore, keep pending
    pending = none
    confirming = c; confResp = msg; confTo = [source]; confAt = confSent = now; confCount = 1
    confFraming = the framing msg came in (sealed or not)                          # v0.5.19
    tries = 0                                           # the peer is there: no backoff
    send Conf to source, in confFraming

on Resp byte-identical to confResp while confirming (the same response by another path):
    if source may join confTo (≤ 4 known addresses, ≤ 2 others, each once; §7.5 admit):
        confTo += source; send Conf to source, in the framing this copy came in

on Resp or Resp2 whose sid no pending or confirming exchange has (a late one; v0.5.19):
    if it came directly, not through a relay
       and some peer's done has this sid, and its SHA-256 is the one kept there
       and that peer has a PSK, set less than lateResp (5 s) ago, and no lastDirect
       and source is a non-relay map endpoint of the peer's, or WireGuard's path with it (§7.12):
            lastDirect = source                         # nothing is sent, nothing else changes
    else drop

on Ack (type 0x14) whose sid matches some peer's confirming, age(confAt) < 10 s and tag valid:
    done = (sid, SHA-256(confResp));  confirming = none; drop every awaiting entry of that peer (§7.3)
    pskAt = now; failedAt = none; tries = sinceOK = 0; refused = crossTried = false; lastDirect = (§7.8)
    install(c.psk, rekey = true)
```

(`client/pq/pq.go:787-792,1009-1035,1089-1095,1228-1384,1877-2041`)

- **Backoff.** With no sign of the peer, attempts go out at t = 0, 5, 10, 15, 25, 45, 85,
  165, 325 s and then every 5 minutes. `tries` returns to 0, so
  the next attempt follows the last by 5 s at most, when: a new InitAuth of the peer's is accepted;
  a Resp of the peer's verifies; an exchange completes; the map brings different `Endpoints` for
  the peer; the datapath reports a valid WireGuard handshake initiation from the peer; or the
  daemon kicks (§7.9).
- A new Init (new `sid`) replaces the pending one at every attempt, and a pending Init is
  forgotten after 10 s, so a responder's answer must arrive within 5 s during the quick retries
  and within 10 s after that.
- A responder may answer several copies of one Init (one per path, §7.5). The initiator uses the
  first valid Resp and moves to `confirming`; **the same Resp arriving by another path adds that
  path to the Conf's destinations**, so a path that carries responses but not confirmations
  doesn't stall the pair.
- **Copies of a response take turns (new in v0.5.19; `client/pq/pq.go:1936-1999`).** Copies come by
  several ways at nearly the same time. A client that handles messages on more than one thread (one
  reading a relay's connection, one its own socket) MUST NOT drop a copy because another copy of the
  same response is just being checked: it waits, and is then looked at anew, as a copy of the
  response now being confirmed. Otherwise the way the second copy came by is never learned, and a
  pair with a working direct path rotates through the relay every time. One that handles all messages
  on one thread has this by itself. Only one of the copies costs a check and a token.
- **A late response teaches the direct way (new in v0.5.19; `client/pq/pq.go:1009-1035,1335-1339,2020-2025`).**
  An exchange may be carried to its end by a relay (Resp, Conf, Ack) before the copy of the response
  that took the direct way is handled. That copy finds no exchange, yet it shows that the way works in
  both directions: the Init arrived by it, and the response came back. If it is **byte-identical** to the
  response taken, comes within 5 s of the exchange's end from an address the map lists for the peer
  (or on WireGuard's path with it), and the exchange taught no direct address, that address becomes
  `lastDirect`, and the next rotation begins there (§7.8). It gives no Conf and moves nothing else. What
  is kept for this is forgotten after the 5 s, when the peer's static key changes, and when the peer
  leaves the map. A client SHOULD do this; one that doesn't sends its next rotation to every path
  again, which is slower on the relay's budget but correct.
- **Pre-check before the budgets (new).** A response is first held against the pending exchange
  its `sid` names (§5.5): it must have the form (§3.5) that exchange asked for and, if that is a Resp2,
  a valid `resp_tag`. One that fails is dropped without taking a token from any budget below and
  without any KEM work, and the exchange stays pending
  (`client/pq/pq.go:1869-1925`, `client/pq/budget.go:16-32`). Of an exchange begun with an Init2
  the budgets therefore count only responses its responder itself made; of one begun with an
  Init they count, as before, whatever arrives under the session id in the right form.
- **Resp checks are budgeted.** Checking a Resp costs two sx1 decapsulations (P-521 + ML-KEM-1024 each, about 1 ms in all)
  before its `confirm` tag can be compared, and the `sid` it is matched by travels in clear, so anyone who
  saw the Init can send failing responses. Per peer, responses from an address the peer is
  known at (map endpoint, last direct address, where its messages were last heard, WireGuard's
  path with it, any relay path; §7.8) are checked at most 8 at once, then 2 a second; responses from any other address
  at most 4 at once, then 1 a second, and each of these also needs a token from a per-source
  budget (4 /s, burst 8; IPv4 address or IPv6 /64) and an overall one (32 /s, burst 64) shared
  with the trial MACs of §7.5. A response over budget is dropped unchecked and the exchange stays
  pending (`client/pq/budget.go:16-65`, `client/pq/pq.go:1947-1971`). The same budgets, with the
  same numbers, apply to a Resp2 that passed its pre-check. The peer's own response
  normally arrives first and once per path, so an honest pair is unaffected; a pair whose
  responses are being forged loses at most its own exchange until the retry.
- **Cap across all peers (new in v0.6.0-next).** Checks of responses from listed addresses (map
  endpoint, last direct address, heard address, WireGuard's path, any relay path) also take a token from one
  bucket shared by **all** peers: 200 a second, burst 400 (`respAllRate`, `respAllBurst`;
  `takeListed`, `client/pq/budget.go:43-48,54-65,284-288`). A listed source address can be
  spoofed, and a forged response now costs about 1 ms to reject, so without it many targeted
  peers multiply the work; with it forged responses cost at most about a fifth of a core. Honest
  traffic needs about one check per peer per `Rotate` (30 s), so a node with fewer than about
  6000 peers is unaffected. A response over this budget is dropped unchecked like any other.
  A compatible client SHOULD bound checks across peers comparably.
  **Order** (the v0.6.0-next contract did not say): the per-peer token is taken first
  and the shared one only if the peer's budget had one; when the shared bucket then refuses,
  the per-peer token stays spent (`st.respListed.take(…) && m.respAll.take(…)`,
  `client/pq/budget.go:284-288`). For a response from any other address the order is the peer's
  `respOther` token, then the per-source and overall source budgets, likewise without giving
  back (`client/pq/budget.go:59`). The order is not observable by a peer; a client MAY take the
  tokens in either order and MAY return the first when the second is refused.
- Conf timing: sent at t₀, resent at ≈ t₀+1, +2, +3, +4 s (5 transmissions), abandoned at
  ≈ t₀+5 s. While `confirming`, no new Init is sent to that peer.
- **An Ack that comes too late installs nothing (v0.5.21; `client/pq/pq.go:1286-1300,2006-2019`).**
  An exchange that has waited for its Ack for 10 s since the **first** Conf is over, whether or not
  a timer has had its turn: timers don't run while the system sleeps, and an Ack may be the first
  thing that arrives after a wake. The PSK was agreed before the sleep, the peer has given it up,
  and it would be installed with the age of a new one. The age counts sleep (§7.1), is checked when
  the Ack arrives, and is not started anew by a Conf sent again. The same rule for a Conf is in
  §7.5. A client MUST NOT install a PSK on an Ack that comes 10 s or more after its first Conf.
- An Init made for a peer whose static key changed, or that left the map, while it was being
  built is discarded unsent (`client/pq/pq.go:1364-1370`).

### 7.5 Responder state machine

Per peer state: `awaiting[sid]` (Resp sent, waiting for Conf), `acked[sid]` (the accepted Conf,
where it came from, the Ack, and how often it was repeated), `lastInit`, `lastTS`, `lastMAC` and
`lastApart` (of the last accepted InitAuth: when it came, its `ts`, its MAC, and whether it was
skewed or well ahead; up to v0.5.21 `lastSkewed`, which told the first alone),
`lastResp`/`lastRespAt`/`respFraming` (the Resp sent for it and the framing it went in, §6.1), `respTo` (where it went) and `dupFrom` (sources of copies that arrived before that Resp
existed); (v0.5.17) `skewTS`/`skewSeen` (the newest skewed InitAuth and how many came in a row, for
the clock warning); and what guards against replays (v0.5.22): `newest`, the **mark**, which is the
newest `ts` taken that was not well ahead, and `ahead`, the times taken that were (§7.14;
`client/pq/pq.go:333-362`). All are in memory only; `lastTS` = 0 means no Init of the peer's has
been taken in this run.

```
on InitAuth (type 7):                                   # no KEM work yet
    require len(msg) == 3486                             # v0.5.19: before any MAC (§3.4)
    ts = msg[1:9]; mac = msg[9:25]; inner = msg[25:]
    src = source's IPv4 address | IPv6 /64 | (relayed, or on WireGuard's path) the virtual address
    if msg came in sealed frames of peer Q:              # v0.5.19: Q's or nobody's, and no budget
        P = Q if HMAC(K_auth(Q), WG_Q ‖ ts ‖ inner)[:16] == mac, else drop
        expected = Q is one of the ≤ 8 peers expected at src (as below)
    else:
        find the peer P with HMAC(K_auth(P), WG_P ‖ ts ‖ inner)[:16] == mac (constant-time):
            first among the ≤ 8 peers expected at src (their map endpoints, WireGuard's path with
                them (§7.12), lastDirect, viaRelay);
            if none matches: only if the scan budget allows (per src 4/s burst 8, total 32/s
                burst 64) try every peer; else drop
            none → drop
        expected = P was found among the peers expected at src
    if ts ≥ 2^63: drop                                   # v0.5.21: no time there is
    T = the time now, by the mesh's time (v0.5.21; 03 §5.10), in ns since 1970,
        no less than 0 and no more than 2^63 − 1
    d = T − ts  (signed, 64 bits: can't overflow);  skewed = |d| > 2 min     # (v0.5.17 from here)
    well  = ts > T + 10 s                                # well ahead (v0.5.22 from here; §7.14)
    later = ts > P.newest and ts not in P.ahead
    if skewed and later and ts > P.skewTS and expected:                      # sealed or in the clear
        P.skewTS = ts;  P.skewSeen += 1
        if P.skewSeen ≥ 2: warn that the clocks are > 2 min apart (at most once an hour per peer)
    elif not skewed and later: P.skewSeen = 0
    if ts == P.lastTS and mac == P.lastMAC and age(P.lastInit) < 10 s:      # a copy (another path)
        answer_copy(P, source); return
    if P.lastTS == 0 and |d| > 1 h: drop                 # the first Init taken from P in this run
    if P.newest − T > 2 min 5 s and ts ≤ P.newest and not skewed:
        add P.newest to P.ahead;  P.newest = 0           # both clocks were ahead and are right now
    p = the latest time in P.ahead that is more than 2 min before T, if there is one
    if p: remove it and all before it from P.ahead;  P.newest = max(P.newest, p)
    if ts ≤ P.newest or ts in P.ahead: drop                                  # replay
    if skewed and P.ahead isn't empty and ts ≤ the latest in P.ahead: drop
    if age(P.lastInit) < 1 s and (skewed or well or not P.lastApart): drop   # rate limit (see below)
    P.lastTS, P.lastInit, P.lastApart, P.lastMAC = ts, now, skewed or well, mac
    if well: add ts to P.ahead                           # past 256, the earliest goes
    else:    P.newest = ts
    P.lastResp, P.dupFrom, P.respTo = none
    require inner[0] == 0x11 or 0x15            else drop
    P.tries = 0;  note where P was heard (§7.8)
    if own exchange takes precedence (§7.3): P.refused = true (§7.10.3);
        send own Init/Conf again to source (§7.3); return
    P.refused = false
    resp, c = Respond(inner)  with lookup answering only for P     on error: drop
        # a Resp for an Init, a Resp2 for an Init2, whatever the map says of P (§3.5)
    if P left the map or its static key changed meanwhile: drop
    if own exchange takes precedence by now: as above; return
    if |P.awaiting| ≥ 4: evict the entry answered longest ago     # v0.5.18; an arbitrary one before
    P.answered += 1;  P.awaiting[sid] = (c, now, n = P.answered)  # n: the order of answering (v0.5.18)
    to = [source]
    if P.lastTS == ts and P.lastMAC == mac:       # still the InitAuth taken last; else a newer one
        P.lastResp, P.lastRespAt, P.respFraming = resp, now, the framing the Init came in
        to += P.dupFrom;  P.respTo = to;  P.dupFrom = none        # was taken meanwhile: its state
    send resp to each address of to (a relay path only within its budget, §7.8),
         in the framing the Init came in (its cut, and sealed iff it was)   # nothing installed yet

answer_copy(P, source):
    note where P was heard (a copy teaches no new address, §7.8)
    if own exchange takes precedence: send own Init/Conf again to source (§7.3); return
    if P.lastResp doesn't exist yet: if source may join P.dupFrom (admit): P.dupFrom += source
    elif age(P.lastRespAt) < 10 s and source may join P.respTo (admit):
        P.respTo += source
        send P.lastResp to source (through a relay only within its budget), in P.respFraming

admit(list, source, max):                # each address once; known addresses and others apart
    source not already in list
    AND (source is an address P is known at ? fewer than max such in list
                                             : fewer than 2 (maxUnlisted) others in list)
    # "known at": a map endpoint, WireGuard's path with P (v0.5.19), lastDirect, viaRelay, or heard (§7.8)
    # max = 8 (maxCopies) for respTo, dupFrom and the crossed Init; 4 for the Conf's confTo

on Conf (type 0x13, len 43), for every peer S:
    if S.awaiting[sid] exists, was answered less than 10 s ago (v0.5.21) and its tag is valid:
        complete with S (below) and stop
    if S.acked[sid] exists and msg is byte-identical to the Conf accepted then:   # retransmission
        if (source is where that Conf came from, or an address S is known at)
               ? fewer than 8 repeats so far : fewer than 2 repeats from elsewhere so far
           and (not relayed, or S's re-Ack relay budget allows):
            resend the stored Ack to source, in the framing msg came in
    complete:
        a = S.awaiting[sid]
        if some entry of S.awaiting has a higher n than a:           # v0.5.18: not the newest answered
            wipe a; delete S.awaiting[sid]; return                   # no install, no Ack; the others stay
        wipe and delete every other entry of S.awaiting              # v0.5.18: they go with this one
        delete S.awaiting[sid]
        if own exchange takes precedence (§7.3): drop it; S.refused = true; return      # no install, no Ack
        drop own pending and confirming for S (lost the race)
        pskAt = now; failedAt = none; tries = sinceOK = 0; refused = crossTried = false; lastDirect = (§7.8)
        forget acked entries older than 10 s; S.acked[sid] = (msg, source, Ack, now)
        install(c.psk, rekey = false)
        send Ack to source, in the framing msg came in (v0.5.19)
            (through a relay only within its budget; the PSK is installed either way)
```

(`client/pq/auth.go:347-479`, `client/pq/pq.go:838-860,1531-1867`). `awaiting` entries expire
after 10 s; `acked` entries are dropped when 10 s old at the next wake or the next completed
exchange.

Notes (normative where they affect the wire):

- **A bare Init or Init2 (type `0x11` or `0x15`, without the InitAuth envelope) and any message of the old
  network's exchange (types 1–6) get no answer and cost no cryptographic work** (dropped at
  reassembly, §6.2).
- The MAC check, the timestamp window and the replay rule run **before** any KEM operation. A
  junk or forged InitAuth from an address no peer is expected at costs one HMAC per peer and is
  subject to the scan budget; when the budget is spent, a **genuine** Init from an address its
  sender is not expected at is dropped too, and succeeds on a retry or from an expected address.
- A responder MUST refuse an InitAuth whose `ts` it has accepted from that peer before, or that is not
  newer than the newest it accepted (its mark; since v0.5.22 upstream leaves out of the mark those
  that were well ahead, and remembers them one by one, below), except an exact copy (same `ts` and `mac`) of the last accepted one **within 10 s of
  accepting it**, which it answers with the same Resp on the copy's own path, **once per source
  address** and on at most 8 known + 2 unknown sources. A copy that arrives while the first is still being
  processed is queued and answered when the Resp exists. If the first copy is dropped after
  acceptance (tie-break, decryption failure, identity mismatch) no Resp is cached and later copies
  get no response; in a tie-break each gets this node's own Init or Conf again (§7.3).
- A retransmitted Conf of a finished exchange is acknowledged again only if it is
  **byte-identical** to the one accepted, and at most 8 (+2) times.
- A Conf's `sid` is looked up across **all** peers and its tag checked against each match: a
  `sid` reused by another peer cannot make the right peer's Conf miss. The lookup goes through
  an index of the peers that have an exchange (pending, confirming, awaiting or acked) under
  that `sid`; an Ack likewise takes the first peer under its `sid` whose `confirming` exchange
  accepts its tag (`client/pq/budget.go:66-120`,
  `client/pq/pq.go:1767-1778,2001-2019`). Behaviour on the wire is unchanged.
- **Expensive work off the socket reader.** On the direct path, an InitAuth whose MAC
  identified its peer (above), and a Resp or Resp2 whose `sid` matches one of this node's
  exchanges, are
  handed to a worker that serves the peers in turn; each peer may have at most **2** such
  messages waiting, and more are dropped (the sender retries). An InitAuth that is dropped here was
  taken already (`P.lastTS` … in the pseudocode); a client MUST then put `lastTS`, `lastInit`,
  `lastApart`, `lastMAC`, `lastResp`, `dupFrom`, `respTo` and the mark back to what they were, and take
  its time out of `ahead`, if it is still
  the one taken last and nothing came of it, or its other copies would count as copies of an Init being answered and never
  be answered (`client/pq/auth.go:323-345`, `client/pq/budget.go:234-243`). A response is handed over only
  if it passes the pre-check of §5.5 for the pending exchange under its `sid`, or is
  byte-identical to the response an exchange now confirming already took (changed: before, the
  `sid` alone was enough, so responses nobody made could fill a peer's two places). Cheap messages (Conf, Ack) and
  messages whose sender is not identified are handled at once; relayed messages were handled
  inline up to v0.5.22 and since v0.6.0 go to the worker like the others, in a lane of their own, so that the copies
  a relay brings don't take the two places of those that came directly (`client/pq/budget.go:122-282`, `client/pq/pq.go:1523-1527`). What comes on
  WireGuard's path (§7.12) is read by the reader of the tunnel's packets, so there a Conf or an Ack
  goes to the worker too, and only if it finishes, or repeats the end of, an exchange in progress
  (new in v0.5.19; `client/pq/pq.go:1395-1460`). Before, one peer
  that kept the reader busy with KEM work delayed every other peer's messages. Not
  observable except as dropped duplicates under load. **Informative:** nothing here is required
  of a client. One that handles these messages where it reads them interoperates; it only lets
  one peer's expensive messages delay the others', which matters more now that every check costs
  about 1 ms and every pair exchanges every 30 s.
- **Only the newest answered exchange is confirmed (v0.5.18; `client/pq/pq.go:1802-1825`).** An
  initiator has one exchange in flight, the last it began (§7.4: each attempt replaces the
  pending Init), so a Conf for an *older* Init this responder answered is not the initiator's
  doing now: someone on the path held it back. Taken before the newer exchange's Conf arrives,
  it installed the older PSK and ended the exchange the initiator was confirming, and the two
  ends differed until the next rotation. Now a Conf whose exchange is not the newest the
  responder answered for that peer ends **only its own exchange**: nothing is installed and no
  Ack is sent. And the Conf of the newest shows which exchange the initiator means: every other
  answered exchange of that peer is wiped with it, so that a Conf of one of them, held back and
  delivered later, finds nothing to install over the PSK both ends agreed on. A responder MUST
  NOT install a PSK on a Conf for an exchange older than the newest it answered for that peer,
  and SHOULD drop the peer's other answered exchanges when one is confirmed. Nothing changes for
  an honest initiator: its one Conf is for the newest Init it sent, and a responder answers a
  peer's Inits in the order of their timestamps (the replay rule above), or, around a time when the
  peer's clock was well ahead, as they arrive (§7.14), so the newest it answered is that one.
- **Room among the answered** (v0.5.18; `client/pq/pq.go:1704-1716`). At most 4 answered
  exchanges per peer wait for their Conf; a fifth evicts the one answered longest ago (it was
  an arbitrary one before, which could be the newest).
- **Times apart (v0.5.17; by the mesh's time since v0.5.21).** Upstream nodes date and check Inits
  by the coordinator's clock as far as they know it (03 §5.10), so the times of two of them differ
  by a few seconds, once each has had an answer, whatever their system clocks say. A client that goes by its system's clock is
  judged by the same rules, and its clock may be off by as much as they allow. The 2-minute window
  refuses nothing by itself. The **first** InitAuth taken from a peer in a run (after the responder
  starts, or after the peer was added) must be within **1 hour** of the responder's time; after that
  any newer `ts` is taken, however far the two clocks have drifted or been set apart, so a pair that
  already agree keep renewing. Before v0.5.17 any InitAuth more than 2 minutes off was refused, so
  **two peers whose clocks differed by more than 2 minutes could complete no exchange**, and a clock
  that drifted past that while a pair agreed ended their PSKs 150 s later. A v0.5.16 (or earlier)
  responder still does that (§7.10.5).
- **A sender whose clock was ahead and is put right (changed in v0.5.22).** An InitAuth dated more than
  10 s ahead of the responder's time is taken like another, but doesn't move the mark; its time is
  remembered by itself (§7.14; `client/pq/auth.go:445-476`). So what the peer dates rightly afterwards
  is newer than the mark and taken at once, and each of the others is taken only once. A remembered
  time counts until it is more than 2 minutes before the responder's time; then the mark takes its
  place, and by then every time within 2 minutes of the responder's is later. While any is
  remembered, a **skewed** InitAuth is taken only if it is later than all of them: from a clock that
  is wrong and runs on, that is, and never from one that is more than 2 minutes behind. A client
  SHOULD do so. One that moves its mark with every InitAuth, as upstream did up to v0.5.21,
  interoperates: it hears a peer whose time was up to 2 min 5 s ahead only once the peer's times have
  passed the mark.
- **A responder whose clock was ahead and is put right.** Then the mark itself is ahead. When it is more
  than 2 min 5 s ahead of the responder's time (`takenWindow`; 2 minutes before v0.5.21) and an
  unskewed InitAuth no newer than it arrives, the mark joins the remembered times and the InitAuth is
  taken, so what the peer sent while the two went by a time that was ahead stays a replay
  (`client/pq/auth.go:259-272,445-460`). The window is a little wider than the 2 minutes so that a
  correction by a second or two changes nothing, and narrower than the sender's 2 min 10 s (§3.4), so
  that the peer's times never go back while the responder still holds the last one against them. A
  mark up to 2 min 5 s ahead stays one: the peer is heard once its times have passed it. A client that
  keeps the mesh's time SHOULD drop such a mark.
- **Times that are no times (v0.5.21; `client/pq/auth.go:250-257,397-409`).** A `ts` of 2^63 or more
  would be a time before 1970 when read as signed, and is refused, after the MAC and before anything
  is recorded. The responder's own time is kept between 0 and 2^63 − 1 in the same way. With both in
  that range their difference fits a signed 64-bit number, so no comparison above can wrap around. A
  client MUST refuse such a `ts`, and MUST compute `d` and `P.newest − T` so that they can't overflow.
- **The warning needs two.** A skewed InitAuth is logged as a clock difference ("the peer's
  clock and this node's are more than 2 minutes apart", with the offset) only when it is the
  second in a row, each newer than the last, that came from a peer expected at its source
  address, and at most once an hour per peer: anyone who recorded an Init can send it again
  later, and its age then reads as skew. An InitAuth that came sealed counts under the same condition
  and no other: its frames say whose it is, and it must still have come from where that peer is
  expected, since recorded frames can be sent again from anywhere too
  (`client/pq/auth.go:359-381,409-431`). An unskewed newer Init starts the count over. The text
  is informative.
- `lastTS`, the mark and the remembered times are kept in memory only. After a responder restart an InitAuth captured within the
  previous hour (was: 2 minutes) is accepted once more; it produces a Resp but no PSK (nothing
  installs without Conf, and the Conf needs the initiator's ephemeral secret), so this is harmless.
  Recorded Inits dated later than ones already taken in this run are taken too, with the same
  result. They don't hold up the peer's own next Init (next item).
- **One Init a second, and the exception (v0.5.21, changed in v0.5.22; `client/pq/auth.go:461-471`).**
  The 1 s `minInitInterval` slot is used up when the InitAuth is accepted, before the Init is
  decrypted; a later failure still uses up that second. But an InitAuth **dated now**, that is, from 2
  minutes before the responder's time to 10 s after it (v0.5.21: within 2 minutes of it on either
  side), doesn't wait for one that **was not**: to a
  responder that has just started, Inits dated some time ago are new too, and the peer's current one
  must not have to queue behind them. One dated now still waits a second after another dated now, and
  one that isn't after any, so a peer has at most two Inits answered in a second. A client SHOULD do
  the same; one that takes strictly one a second interoperates.
- **A Conf that comes too late installs nothing (v0.5.21; `client/pq/pq.go:1772-1778`).** An
  answered exchange ends 10 s after the Init was answered, sleep counted (§7.1), and its age is
  checked when the Conf arrives, not only by the timer that clears the exchange away, which doesn't
  run while the system sleeps. The initiator has given that exchange up by then, so its PSK would be
  held by one end only, with the age of a new one. A client MUST NOT install a PSK on a Conf that
  comes 10 s or more after it answered the Init. (The initiator's side is in §7.4.)

### 7.6 PSK installation and lifetime

- `install(peer, psk, rekey)` is the daemon's `installPSK`, which sets the WireGuard PSK of that peer
  (`client/daemon/daemon.go:679-733`; `05-datapath.md` §7.2). `rekey = true` only on the
  initiator (on the Ack): the userspace datapath then starts a WireGuard handshake immediately; the
  kernel datapath ignores it and uses the new PSK from the next natural handshake. For a peer
  whose daemon was seen to start over, the handshake is started from this side whichever role it
  had (§7.9).
- Installs are sequenced per peer: each decision gets an increasing sequence number and is applied
  only if no newer decision was made meanwhile, so a stale fail-closed random PSK can never overwrite
  a fresh one (`client/pq/pq.go:2053-2076`).
- Before the first successful exchange the WireGuard PSK is a random placeholder
  (`client/daemon/daemon.go:750-760`); **never zero**.
- Lifetime: the PSK stays installed until replaced. The designated side replaces it every ~30 s,
  the other side at ~38 s if that didn't happen. If no exchange succeeds for **150 s** after
  `pskAt` (sleep included, §7.1), a random PSK is installed (fail closed) and `failedAt` is set
  (reported as `pq_failed` in `subspace status`) until an exchange succeeds. A changed static key
  fails closed at once.
- **Failing closed ends the sessions.** A new PSK only applies to the next WireGuard
  handshake, so when the random PSK is installed because the PSK expired or the static key changed,
  the node also drops the peer's established WireGuard sessions, which were agreed under the PSK
  that just ended (`client/pq/pq.go:571-581,2059-2076`, `client/daemon/wiring.go:461-470`;
  `05` §7.3). A compatible client MUST stop using WireGuard session keys agreed under a PSK it has
  failed closed on.
- PSKs are not persisted; after a daemon restart every peer starts from a random placeholder
  (and see §7.9 for how the peers learn of the restart).

### 7.7 Failure handling summary

| Event | Effect |
|---|---|
| Malformed / wrong-length message, bad frame, empty fragment | silently dropped |
| bare Init (`0x11`) or Init2 (`0x15`), the old network's types 1–6, any unknown type | dropped at reassembly; no cryptographic work, no answer |
| InitAuth: not exactly 3486 bytes; no peer's MAC matches (or the scan budget is spent); `ts` of 2^63 or more; the first one taken from the peer in this run with a `ts` more than 1 h off; `ts` not newer than the mark, or remembered as taken (replay); a skewed `ts` not later than all that are remembered (§7.14); second within 1 s, unless it is dated now and the one before was not; inner type neither `0x11` nor `0x15` (§7.5) | dropped before any KEM work |
| InitAuth whose inner Init identity is not the MAC's peer, doesn't decrypt, or carries another suite id | dropped (`ErrUnknownPeer` / `ErrAuth` / `ErrMalformed`), logged at debug |
| copy of the last accepted InitAuth (other path) within 10 s | the same Resp sent to the copy's source, once per source |
| Init from the peer while the node's own exchange takes precedence | not answered; own Init (or Conf) sent again to its source |
| Resp with unknown sid, bad confirm | ignored; pending kept until replaced/expired |
| Response not in the form the pending exchange asked for (a Resp for an Init2, a Resp2 for an Init, a wrong length), or a Resp2 whose `resp_tag` is wrong | dropped before any KEM work, counted against no budget; pending kept |
| Resp checks over the per-peer, per-source or all-peers budget | dropped unchecked; pending kept |
| Copy of a response that arrives while another copy is being checked | waits its turn, then counts as a copy (§7.4; v0.5.19) |
| The response of the exchange that completed last, come again directly within 5 s | teaches the direct address if the exchange taught none (§7.4); no Conf (v0.5.19) |
| Conf with bad tag or unknown sid | ignored (a byte-identical repeat of a finished exchange's Conf gets its Ack again, limited) |
| Conf for an Init answered before the node's own, winning exchange started | dropped: no install, no Ack |
| Ack with bad tag / unknown sid | ignored |
| Conf 10 s or more after the Init was answered, Ack 10 s or more after the first Conf (sleep counted) | ignored: nothing is installed, no Ack is sent; the next exchange agrees on a new PSK (v0.5.21) |
| No Resp | new Init (new sid) after 5 s, three times; then the wait doubles to 5 min |
| No Resp by the time the next attempt is due, on the designated side, and an Init or Conf of the peer's was refused for that exchange | the node makes way: its pending exchange is dropped, it starts none of its own for 14 s, and the peer's next Init is answered (§7.10.3) |
| InitAuth carrying an Init2 at a client that does not implement it (v0.6.0-next) | the envelope is accepted (`ts` recorded, the peer's 1 s slot used), the message dropped unanswered (§3.4) |
| No Ack after 5 Confs | confirming dropped; next Init 5 s after the last attempt at the earliest |
| Responder installed but Ack lost every time | PSK mismatch until the next exchange: the initiator has no new PSK (or an old one) and tries again at once without backoff; failing that the responder rotates at 30 s or 38 s |
| Sealed frame (`53 51 02`) that no peer's key opens, or at a client without `pq-sealed-frames` | dropped, no answer; the peer's retry is sealed again (§7.11) |
| SQ frame at the WireGuard port from an address that isn't the direct address of exactly one peer, or at a client without `pq-wg-port` | dropped, no answer (§7.12) |
| Relay budget spent | the Init, Resp or Ack is not sent through the relay; direct paths are unaffected |
| the times by which two peers date and check Inits (03 §5.10) > 2 min apart | exchanges go on; a warning is logged (§7.5) |
| those times > 1 h apart | the first InitAuth in a run of the receiving side is dropped, so a pair in which neither side has taken one from the other gets no PSK (fail closed); once a side has taken one, it takes every newer one |
| Peer's static KEM key changed | exchanges dropped, random PSK, WireGuard sessions ended, start over |
| No exchange for 150 s (sleep counts) | random PSK (fail closed), WireGuard sessions ended |

### 7.8 Addresses, paths and relay budgets

(`client/pq/pq.go:825-1071`)

A node keeps, per peer: `lastDirect`, the address the peer was last heard from **directly** during
the last completed exchange (none if that exchange was carried only by a relay, until a late response
teaches one, §7.4; it may be WireGuard's path with the peer, §7.12); `viaRelay`, the
peer's virtual relay address once a relay delivered one of its authenticated messages; and `heard`,
the direct source of the peer's latest authenticated message in the current exchange. A message
counts when it is an accepted InitAuth, a verified Resp, an accepted Conf or an accepted Ack.
A **copy** of a message already held (the same InitAuth or Resp again) updates these only if it
comes from an address the peer is already known at (a map endpoint, `lastDirect`, `viaRelay`, or
WireGuard's path with it): whoever saw a message can send it again from
anywhere, so a copy teaches no new address. A message that came on WireGuard's path with **another**
peer teaches nothing at all, copy or not (`client/pq/pq.go:977-1007`).

**A relay's attribution doesn't move another peer's relay address.** A relay names the
sender of what it delivers, and the daemon injects a relayed message as coming from the named
peer's virtual address (§6.3). When a peer's `Endpoints` include its own relay path (the daemon
always lists it, §7.2), a relayed message that authenticates as that peer's but arrives from a
virtual address that is not among them — one the relay attributed to another peer — no longer
sets `viaRelay` (`client/pq/pq.go:997-1002`); otherwise a relay (or a peer replaying the first
peer's messages through it) could redirect the first peer's PQ traffic to another peer's relay
path. A client MUST NOT take a relay's word for whose relay path a PQ
message's peer is at.

Where an attempt goes (`targets`, `client/pq/pq.go:862-934`; `WGP` stands for WireGuard's direct path
with the peer, new in v0.5.19; a client without it reads `wg` as false):

```
wg     = WireGuard has a direct path with the peer now (§7.12)
direct = [lastDirect, unless it is WGP and not wg]
         + [WGP, if wg and the peer's caps list pq-wg-port]
         + the non-relay Endpoints                       (duplicates removed, order kept)
relay  = the relay Endpoints + [viaRelay]
vouched(a) = wg                                                if a is WGP
             otherwise: the peer's live WireGuard address (§7.9, SetLive) is a's address
             or some non-relay Endpoint has a's address        (addresses unmapped; ports not compared)
if sinceOK == 0 and a PSK is held and lastDirect is set and vouched(lastDirect)
   and not (lastDirect is WGP and wgMoved (§7.9)):        → [lastDirect] only      # a rotation's first Init
elif relay is empty:                                      → first 4 of direct
elif sinceOK == 0 and a PSK is held and lastDirect is not set
   and not wgMoved and direct has more than one:          → [one of direct, relay[0]]      # v0.6.0, below
else:                                                     → first 3 of direct + relay[0]
```

**WireGuard's path is a target on two grounds** (new in v0.5.19; `client/pq/pq.go:871-880,895-897`), and
both need WireGuard to have a direct path to the peer now:

- the peer's entry lists `pq-wg-port`: it is then the second place of `direct`, or the first if there is no
  `lastDirect`;
- it is itself the peer's `lastDirect`, because messages of the peer's came by it in the last completed
  exchange (or a late response did, §7.4). Then it is the first place **whatever the peer's entry lists**,
  and, under the conditions of the single target above, the only one: a rotation's one Init goes there.
  That is so when the map lags behind the peer (it started the exchange there itself, so it takes one
  there), and for a time after the peer stopped listing the name, say because it now runs a kernel
  datapath: the Init then draws no answer, the retry 5 s later goes to every path, and the exchange
  that completes sets `lastDirect` anew. (Upstream test `TestWireGuardsPathLearnedFromThePeer`,
  `client/pq/wgpath_test.go:288-302`.)

Without a direct path of WireGuard's, neither ground makes it a target, and a `lastDirect` that is
WireGuard's path is passed over as if there were none.

**A rotation of a relayed pair (new in v0.6.0; `client/pq/pq.go:901-918,929-934`).** After an exchange that only a relay
carried, the next rotation's first Init goes to the relay and to **one** of the peer's direct addresses, not to three. Which
one: the *likeliest*, where WireGuard's packets go (`WGP`, or the first address with the IP address of the peer's live
WireGuard endpoint), in two rotations of three; in the third, and in every one if there is no such address, each of
`direct` in turn. A retry goes to every path as before. For a peer this only means fewer copies of an Init.

So a rotation's first Init is one message to where the peer last answered directly and no relay
sees it; a first exchange, any retry and a renewal (§7.9) (up to v0.5.22 also a rotation with a peer whose last
exchange needed the relay) go to every path at once, the relay path being one of them and **never
the only one while the peer has addresses of its own**.

**Something else must vouch for the single address (v0.5.18; `client/pq/pq.go:889-897,936-968`).**
`lastDirect` is learned from a message of the exchange, and such a message can be a copy of the
peer's own, sent first from anywhere by whoever saw it. A rotation whose one Init went to an
address learned that way went wherever that party chose, and five seconds passed before the
retry. So the single-address case now needs a second word for the address: the map lists an
endpoint of the peer's at that address (the port is not compared: a NAT gives the exchange's
socket a port of its own), or the peer's WireGuard packets, which nobody can send for it, come
from that address. Otherwise the rotation's first Init goes to every path like a retry
(`lastDirect` is still first among them). A client that sends a rotation to one address SHOULD
apply the same test; one that always sends to every path needs none. WireGuard's path vouches for
itself while it is there, except after a sleep or a change of network (`wgMoved`): the peer takes
frames on it only from where its own WireGuard has this node, and that may be an address this node
no longer has.

**Relay budgets.** What goes through a relay is charged to the node's share of the relay's
capacity, so a node limits it per peer with token buckets that refill one token per 10 s
(`client/pq/pq.go:108-117,1314,1583-1584,1627,1737,1760-1762`): Inits (own attempts and crossed
resends) burst 4; Resps (first answers and copies) burst 3; first Acks burst 3; repeated Acks
burst 3. A message over budget is not sent on the relay path; the same message on direct paths is
unaffected, and state changes (an attempt counted, a PSK installed) happen regardless. An honest
pair needs one of each per rotation (every 30 s, well within one token per 10 s). A compatible
client SHOULD keep its relayed PQ traffic within these rates: an upstream peer will not answer
faster through a relay. Nothing sent on WireGuard's direct path is charged to them.

### 7.9 What the daemon tells the engine

(`client/pq/pq.go:607-712,761-777`)

| Trigger | Effect on the exchange |
|---|---|
| The system woke or the network changed (`client/daemon/netwatch.go:174-183`) | `KickAll`: for every peer `tries = 0` and the next attempt, **if one is due** (no PSK, or the PSK is at its rotation time), follows the previous one by `kickWait` = 1.5 s instead of the backoff. A fresh PSK is left alone. Also sets `wgMoved` for every peer until its next completed exchange (v0.5.19): WireGuard's path is then not used alone (§7.8). |
| A valid WireGuard handshake initiation arrived from the peer (userspace datapath; `client/daemon/wiring.go:95-101`) | `Seen`: `tries = 0`. Cannot make attempts more frequent than `RetryEvery`. |
| The datapath asks when the PSK rotates (`client/daemon/wiring.go:102-109`) | answers `pskAt + Rotate`; the datapath delays its own timer rekey for a rotation that is about to bring a handshake (`05` §7.2). |
| Every look of the path loop (07 §11; `client/daemon/paths.go:256-260`; v0.5.18) | `SetLive`: for each peer, the address of its current WireGuard endpoint as the datapath reports it, if that is a direct address (not a relay path's virtual one); a peer without one has none. It is what `vouched` reads (§7.8); it starts and changes no exchange. **Whether WireGuard has completed a handshake with the peer is not asked** (see below). |
| A relay that couldn't be sent through a moment ago took this node's registration (v0.6.0; `client/pq/pq.go:659-687`) | `RelayUp`: every pending Init is sent once more, the same bytes, to the peer's relay address, within the budget for Inits through a relay (§7.8). Before, it waited for the next attempt, 5 s after the first. A responder sees a copy (§7.5). |
| **The peer's daemon started over** (`client/daemon/apply.go:385-408,528-539`) | `Renew`: the PSK is replaced **now**, however fresh it is and whichever side is designated: `due_in = 0`, `tries = 0`, kicked, and `sinceOK ≥ 1`, so the Init goes to every address, cut at 1100 (and sealed if the peer lists `pq-sealed-frames`). |

**What the live address says before a handshake.** The daemon takes the endpoint of every peer the
datapath lists, handshake or not. That is safe because of what an endpoint can be. Until
WireGuard has taken a packet of the peer's, it is the one the client itself gave WireGuard: the first
candidate of the map entry, or one its path selection set, which is a map candidate or an address
confirmed by an authenticated PunchAck (07 §10.4). Such an address vouches for nothing the map or the
probe did not. After that WireGuard moves it only on a packet that authenticates as the peer's. A
client whose WireGuard implementation reports an endpoint from an unauthenticated packet MUST NOT use
it here; a client MAY leave out peers with which no handshake has completed, with the same result in
every case where the map lists the address. On the kernel datapath a relayed peer's endpoint is a
local forwarder of the client's (`05`), which is no address of the peer's and vouches for nothing.

**A restarted peer is re-keyed by the nodes that can reach it.** A daemon that starts over holds
no PSK and no WireGuard session, and toward peers it may only answer it may have no address to
start an exchange from (§7.2, reply-only peers). A node therefore treats a peer as started
over when, from one applied map to the next, either

- its `peers[].instance` changed from one non-empty value to a different non-empty value (the
  session token every daemon reports, passed on by the master only to nodes that may open
  connections to the peer; `core/api/api.go:566-571`,
  `03` §5.1), or
- its `peers[].client_version` changed from one non-empty value to a different non-empty value
  (an update is a restart; this is what catches a peer updated from a client that sent no token).

A value seen for the first time, or an empty one, says nothing. On that event the node calls
`Renew` and, when the resulting PSK is installed (as initiator or as responder), it starts the
WireGuard handshake itself: the userspace datapath is asked to rekey; on the kernel datapath the
node drops its session with the peer; and in both cases it sends **one UDP datagram of one byte to
the peer's mesh IPv4 address, port 9** through the tunnel so that its WireGuard has a packet to
handshake for (`client/daemon/daemon.go:679-748`). Nothing listens there and the peer's filter
drops it unless policy admits the port.

Requirements: a client MUST accept an InitAuth from the non-designated side at any time, including
while it holds a fresh PSK with that peer (that is how a restarted node is re-keyed, and how the
late rotation of §7.3 arrives). A client SHOULD report a per-daemon-session `instance` token and
SHOULD renew on a peer's token change as above; a client that does neither interoperates, but
after its own restart a peer that may not be reached by it stays without a tunnel until that
peer's next rotation (up to about 38 s).

### 7.10 Tagged responses, making way and waiting out (new since v0.6.0-next)

(`client/pq/pq.go:78-88,139-150,307-314,805-823,1133-1159,1258-1311,1322-1331,1353-1358,1637-1648,1662-1663,1672,1691,1830,1869-1934`,
`client/pq/budget.go:16-32,244-278`, `client/daemon/apply.go:132-138,436-443`,
`client/daemon/sync.go:232-251`, `master/coord/netmap.go:341-367`, `master/coord/nodeapi.go:473-478`,
`core/api/api.go:198-203,620-628`; upstream tests `client/pq/resptag_test.go`)

#### 7.10.1 The capability `pq-resp-tag`

The name `pq-resp-tag` appears in two places, with one meaning: **this client answers an Init2
with a Resp2 (§3.5), and as a pair's designated initiator it makes way as §7.10.3 says.**

1. **In a client's sync request.** A client that has both behaviours lists `"pq-resp-tag"` in
   `caps` of every sync request it sends, next to its sync capabilities (upstream's daemon gives
   `"kem-hash", "pq-resp-tag", "pq-sealed-frames"`, and `"pq-wg-port"` on the userspace datapath,
   `client/daemon/sync.go:234-251`, and its control client adds `"report-hash"` and `"map-delta"`,
   `client/control/control.go:433-438`; `03`, sync request). It says
   nothing about the sync itself; it is the client's word about its own key exchange.
2. **In `peers[].caps` of the signed map** (`04` §5.5). The master puts `"pq-resp-tag"` on a
   node's entry in every other node's map while the last report it holds from that node lists
   it, and on no other ground: not by `client_version`, not because the master runs with
   `-withhold-from-old-clients`, and for a bare reply-only entry as for a full one. A node the
   master has no report from since it started (`04`) is without the cap until its first report.
   A master from before the capability ignores the name in the request, and then no entry
   carries it.

A node reads it per peer as `RespTag` (§7.2). Requirements:

- A client MUST NOT list `pq-resp-tag` unless it answers every acceptable InitAuth that carries
  an Init2 with a Resp2 and makes way as in §7.10.3. A node that sees the cap sends that client
  nothing but Init2s, and relies on the making way where it holds the higher key.
- A client that lists it MUST go on answering an Init with a Resp: peers whose map does not
  (yet) carry the cap, and peers that do not implement the form, send Inits.
- A coordinator MUST NOT put `pq-resp-tag` on an entry except on that node's own current report.

#### 7.10.2 Which form an exchange takes

- **Initiator.** Every Init this node makes for a peer with `RespTag` is an Init2: the first
  attempt, every retry, a renewal (§7.9), and the copy sent again when exchanges cross (the
  same bytes, §7.3). For any other peer it is an Init. The form is decided by the signed map as
  applied when the attempt is made, and by nothing that did or did not arrive: **there is no
  falling back** to an Init when Init2s draw no answer, and none the other way. When a new map
  adds or removes the cap for a peer, the next attempt follows it; an exchange already pending
  keeps its form and accepts only the response it asked for (§5.3).
- **Responder.** Whichever form arrives is answered in kind (§3.5), whatever `RespTag` says of
  the sender. Copies of the Init2 on other paths get the same stored Resp2 (§7.5), in the framing
  of the copy that was answered first (§6.1).
- **Responses, in order** (`handleResp`): (1) the pending exchange is found by `sid`; a response
  byte-identical to the one an exchange now confirming took only adds its path to the Conf's
  destinations (§7.4); (2) the pre-check of §5.5, without any lock the timer needs; (3) the
  budgets of §7.4; (4) the full check of §5.3.
- **A map that lists the cap for a peer that does not have it** (a client put back to an older
  release, until its next report reaches the map): this node's Init2s to it are never answered.
  The pair keeps its PSK by the peer's own exchanges, which this node answers in the form they
  come in; where this node is the designated side it makes way for them (§7.10.3). In
  upstream's simulation of such a pair, over ten minutes with either side holding the lower
  key, no PSK got older than 120 s and none failed closed (`TestTagListedForAPeerWithoutIt`,
  `client/pq/resptag_test.go:526-551`).

#### 7.10.3 Making way (the designated side)

State per peer: `refused` (a boolean) and `yieldedAt` (a time).

- `refused` is **set** when, while this node's own exchange takes precedence (§7.3: it is the
  designated side and has an Init pending or a Conf outstanding), it leaves a new InitAuth of
  the peer's unanswered, or drops a Conf of the peer's for an Init it answered earlier. A copy
  of an InitAuth already seen does not set it.
- `refused` is **cleared** when this node sends a new Init of its own; when its pending Init
  expires (10 s); when it gives up an outstanding Conf (5 transmissions); when an InitAuth of
  the peer's is accepted for answering; when an exchange completes; and when the peer's
  exchanges are dropped (static key changed, peer removed).
- **The rule.** When the engine wakes and an attempt for the peer is due (§7.3, `wait ≤ 0`; so
  no Conf is outstanding), and `refused` was set when that pass began, and the pass did not
  itself give up an outstanding Conf, the node **makes way** instead of attempting: it wipes its
  pending Init if one is left, clears `refused`, sets `yieldedAt = now`, and sends nothing. The
  attempt is not counted (`tries`, `sinceOK` and `lastAttempt` are unchanged).
- For `yieldWait` = **14 s** after `yieldedAt` the node starts no exchange of its own with that
  peer (§7.3), whatever else is due, a renewal (§7.9) included. With nothing of its own in
  flight it answers the peer's next Init like any other (§7.5), and the pair ends on the
  peer's exchange. 14 s is the peer's pending lifetime (10 s) plus the 4 s a Conf is resent
  for: time for the peer's next attempt to come, on either of its rhythms, and be completed.
- After those 14 s the node's own attempts resume as §7.3 says. If the peer's Init was answered
  but its Conf has not come, the node's new exchange is in flight and takes precedence again:
  the peer's late Conf is dropped and both ends take the new exchange (§7.3).

In the usual case this plays out as follows. The designated side sends an Init at `t`; the
peer's own Init arrives and is refused; no Resp comes. At `t` + 5 s (the retry; 1.5 s after a
kick, later once the backoff of §7.4 has grown) the node makes way instead of retrying. The
peer's next Init (5 s after its last one while it retries quickly) is answered, and the exchange
completes in the peer's direction. A pair thus needs only one of its two directions to work.

Not making way: an exchange that drew a valid Resp is not one that drew no response. While its
Conf is outstanding no attempt is due; if the Ack never comes and the Conf is given up,
`refused` is cleared and the node tries again at once, because the peer may already hold the
new PSK and have no reason to start an exchange. An exchange that completes clears `refused`,
and the next rotation goes out on time.

The rule does not depend on the peer's `caps`: a node at this contract makes way for any peer.
Requirements: a client that lists `pq-resp-tag` MUST make way as above, when its next attempt
falls due, and SHOULD then keep upstream's 14 s without an exchange of its own. A client that
does not list it need not make way; its peers then apply §7.10.4. A node that makes way MUST
drop its own exchange before it answers the peer's Init, so that the two can never both
complete.

#### 7.10.4 Waiting out a peer that may not make way (the other side)

A lower-key peer that does not make way (a v0.6.0-next client) answers none of this node's
Inits while an exchange of its own is in flight, and every InitAuth it accepts from this node
resets its retry backoff (§7.4), so that its retries stay 5 s apart and one is always in flight.
A node that holds the **higher** key therefore holds back toward a peer **without** `RespTag`:

```
crosses(now) = this node is not the designated side for the peer        # the peer holds the lower key
           AND the peer's entry does not list pq-resp-tag
           AND an InitAuth of the peer's was accepted less than waitOut (11 s) ago

at each attempt (§7.4):  crossTried = crosses(now)
in §7.3:                 if crossTried and crosses(now):  wait = max(wait, 11 s − age(the peer's last accepted InitAuth))
```

So after one attempt that went out while the peer's own exchange could be in flight (it is
often what shows the peer where this node is, §7.3), the next waits until the peer has sent no
Init for 11 s (the peer's pending lifetime and one second for the clocks and the path); by
then the peer's retries have thinned out and its last Init has expired, and this node's Init
is answered. That attempt goes out when `crosses` is false, which clears `crossTried`, so the
attempt after it may again go out into an exchange of the peer's. With a peer that lists
`pq-resp-tag`, or whose own exchanges complete, the hold never applies. `crossTried` is also
cleared when an exchange completes. This is local pacing: a client SHOULD do the same, and
one that does not still interoperates.

#### 7.10.5 Mixed pairs (informative)

(For the capabilities of v0.5.19 see the table of §7.11 and §7.12, "One side only".)

"Current" is a client that lists `pq-resp-tag`; "older" is a client at
v0.6.0-next (or upstream `2b5e305`), which neither lists it nor knows types `0x15` and `0x16`.

| Pair, and what the map says | Messages | Behaviour |
|---|---|---|
| current ↔ current, each entry lists the cap | Init2 / Resp2 both ways | responses are pre-checked by tag; the designated side makes way |
| current ↔ current, the cap is in neither entry (a master from before the capability) | Init / Resp both ways | as v0.6.0-next on the wire; the designated side still makes way; the other side also applies §7.10.4, since the entry does not list the cap (it delays that side's second attempt in a row, nothing else) |
| current ↔ current, the cap is in one entry only (one node's report has not reached this master since it started) | Init2 / Resp2 in one direction, Init / Resp in the other | each exchange completes in the form it was begun in |
| current ↔ older | Init / Resp both ways; the older client's entry never lists the cap, and it ignores the cap on the current client's entry | where the current client is the designated side it makes way; where the older one is, the current client applies §7.10.4 |
| current ↔ older whose entry lists the cap (stale report after a rollback) | the current client's Init2s go unanswered; the older client's Inits are answered with Resps | the pair lives on the older client's exchanges until the next map (§7.10.2) |
| older ↔ older | Init / Resp | unchanged |

An older client drops a Resp2 at reassembly (its count check has no entry for type `0x16`) and
an Init2 after the InitAuth checks (§3.4). Neither is ever sent to it unless the map wrongly
lists the cap for it.

### 7.11 Sealed exchanges (`pq-sealed-frames`, new in v0.5.19)

**The capability.** Optional. A client that opens the frames of §6.4 says so by listing
`pq-sealed-frames` in `caps` of its sync request (03 §5.1); the coordinator then lists
`pq-sealed-frames` in the `caps` of that node's entry in its peers' maps, on that word alone: never
by the client's version, never because of `-withhold-from-old-clients`, and only while it holds a
report of the node that lists it (04 §5.5; `master/coord/netmap.go:332-367`,
`core/api/api.go:204-206,629-634`). A client MUST list it only if it opens sealed frames and answers
them sealed. Upstream v0.6.0 lists it always (`client/daemon/sync.go:234-238`).

**What a node sends** (`client/pq/pq.go:151-158,1318-1325`):

- An exchange it **starts** with a peer whose map entry lists the capability MUST go sealed: the
  first attempt and every retry, on every path (direct, relay, WireGuard's). There is **no
  fallback** to frames in the clear when nothing comes back: the signed map alone decides, never
  what did or did not arrive.
- An exchange it starts with a peer whose entry does not list it goes in the clear (§6.1); the peer
  would drop anything else.
- Every **answer** goes in the framing the message it answers came in, whatever the map says: a Resp
  or Resp2 as its Init, a Conf as the response, an Ack as the Conf; a copy sent again as the
  original (`client/pq/pq.go:1632-1644,1863-1865,1904-1906,1931-1933`). A message of this node's own
  exchange that is sent again because two exchanges crossed (§7.3) goes in the framing it was first
  sent in (`client/pq/pq.go:1582-1592`).

The framing (§6.1) is both things together: sealed or not, and the larger cut or the smaller. It has
nothing to do with the *form* of an exchange (§3.5), which is part of the message. A response to a
sealed Init that came in three fragments goes sealed and cut at 1180; to one that came in four,
sealed and cut at 1100.

**What a node accepts.** Both versions, from any peer. A node MUST NOT refuse a frame in the clear
because the sender's entry lists `pq-sealed-frames`, nor because the sender's previous messages were
sealed: the map a peer holds of *this* node can be older than this node's report (after an upgrade,
a restart of the coordinator, or while its sync is out), and that peer then rightly starts in the
clear. Nothing is lost by it: the message inside carries the same authentication in either framing,
and messages in the clear are put together apart from sealed ones (§6.4 step 5), so nobody who
writes frames in the clear can disturb a sealed exchange in assembly.

**Mixed pairs and rollbacks** (A lists it, B doesn't, or the map lags):

| Situation | What happens |
|---|---|
| both list it, both maps say so | everything sealed |
| B does not have it | A starts in the clear, B starts in the clear; answers in kind. As v0.5.18 |
| B has just been upgraded, A's map doesn't say so yet | A starts in the clear, B answers in the clear; B starts sealed (its map lists A), A answers sealed |
| B was rolled back to a client without it, A's map still lists it | A's Inits are dropped by B until B's first report reaches the coordinator and A gets its new map; meanwhile B's own exchange, started in the clear, completes. Where A holds the lower key, its own exchange makes way for B's as one that draws no response does (§7.10.3) |
| the coordinator is older than v0.5.19 | it ignores the name in `caps` and lists nothing: every pair in the clear |

### 7.12 The exchange on WireGuard's direct path (`pq-wg-port`, new in v0.5.19)

A node's exchange has a port of its own (§6.3). A firewall may keep that port shut, and a NAT has
another mapping for it or none, while WireGuard's port gets through. Such a pair had a direct
tunnel, and a relay carried each of its exchanges. From v0.5.19 the direct path WireGuard has with a
peer is a **third way** for the exchange, beside the peer's own exchange port and the relay. Nothing
about the frames changes: the same frames, clear or sealed, are sent as UDP datagrams from
**WireGuard's own port** to the address and port the peer's WireGuard is at.

**The capability.** Optional, and only for a client whose WireGuard socket is its own (the userspace
datapath): such a client MAY list `pq-wg-port` in `caps` of its sync request, and MUST NOT list it
if key-exchange frames that arrive at its WireGuard port don't reach its exchange. The coordinator
puts it into the peers' maps on that word alone, as it does `pq-sealed-frames`
(`core/api/api.go:207-211,635-644`, `client/daemon/sync.go:246-251`,
`master/coord/netmap.go:349-365`). Upstream lists it on macOS and on Linux with the userspace
datapath; a node with kernel WireGuard never does.

**Telling datagrams at the WireGuard port apart** (`client/relaynet/magicsock.go:292-322`). A
datagram whose source is a virtual address (`fd73:7562:7370::/48`) is dropped before anything else
(05 §4.2, 07 §3.1). Then, in this order:

| First bytes | What it is |
|---|---|
| `53 52 02`, 5 bytes long or more | a relay-protocol frame (07 §3.1) |
| `0x80` to `0x8f` | a compact Deliver of a relay (07 §3.16) |
| `53 51`, 4 bytes long or more | a key-exchange frame, version 1 or 2 |
| anything else | WireGuard (its messages begin `01`, `02`, `03` or `04`, then three zero bytes) |

**When WireGuard has a direct path to a peer** (`client/relaynet/paths.go:327-387`): the address its
messages were last **answered** at is a direct address (not a relay), and it is also where the
datapath sends to **now**. An address that is only being tried, or guessed for a peer nothing was
heard from, is none. When an address counts as answered is in 07 §11.7: a completed handshake or
received data while the datapath sends there, or a punch probe answered from there (07 §10.4). It
stays so without an age limit, and ends when the datapath sends elsewhere (another address is tried,
a relay is taken) or when the peer's candidates in use change (a new map, or a change of this node's own subnets) and the
map doesn't list it (`client/relaynet/paths.go:503-523`). So this path never carries the very first exchange of a pair
unless a punch went before it: WireGuard has no handshake without a PSK.

**Receiving** (`client/relaynet/magicsock.go:335-350`, `client/pq/pq.go:1395-1432`). A key-exchange
frame that arrives at the WireGuard port:

1. is dropped unless its source address and port are the direct path of **exactly one** current peer
   (IPv4-mapped addresses compared as IPv4; an address two peers have at once belongs to neither).
   This says which way the frame came, not whose it is: the frame and the message are checked like
   any other;
2. is taken **whatever the capabilities say** once step 1 holds and the client implements this path;
   it is reassembled as from a known source of its own (one per peer, §6.2, §6.4);
3. an InitAuth, Resp, Resp2, Conf or Ack that comes of it is handled as in §7.4 and §7.5, off the
   socket's reader: upstream first checks a Conf or an Ack against the exchanges in progress (one
   comparison) and queues it only if it belongs to one;
4. every answer goes back **the same way**: from the WireGuard port to the direct path of the peer
   found in step 1, as it is when the answer is sent. If WireGuard has none by then, the answer is
   not sent (`client/relaynet/magicsock.go:352-368`).

**Sending.** The path is a target of an attempt (§7.4) only while WireGuard has a direct path to the
peer, **and** either the peer's map entry lists `pq-wg-port` or the peer's own messages last came
that way (its last direct address is this path: it sends there, so it takes frames there;
`client/pq/pq.go:874-880`). It comes after the address the peer last answered at directly and before
the map's endpoints; at most four targets in all, the relay last (`client/pq/pq.go:862-934`). If the
peer last answered on this path (listed or not), a rotation goes there alone, like any last direct
address, except when this node changed networks or slept since the last completed exchange
(`client/pq/pq.go:889-897`): then every way is tried. WireGuard's path vouches for itself: it is the
address the peer's own packets come from (`client/pq/pq.go:936-946`).

**When it is learned and given up.** An authenticated message of the peer that came this way makes
it the last direct address of the exchange in progress, and the completed exchange makes it the
first target of the next (`client/pq/pq.go:970-995,1051-1057`). It is not used, and is no target, from
the moment WireGuard's direct path is gone (the peer is reached through a relay, or another address
is being tried): the exchange then goes to the map's endpoints and the relay. A frame that came from
**another** peer's direct path is no evidence for this peer (`client/pq/pq.go:981-985`).

**Accounting.** A send on this path is no WireGuard traffic: it doesn't count for WireGuard's path
selection (07 §11.7), and it is not charged to what a node may send through a relay (§7.8).

**One side only.** If only the peer lists it, a client without it never starts there, and is never
sent anything there **first**: the peer sends to a node's WireGuard port only if the node's own
entry lists the capability, or once the node itself has sent an exchange's messages from there. If
only this node lists it, the peer ignores the name and everything goes as in v0.5.18. A frame that
nevertheless arrives at the WireGuard port of a client without it is junk to WireGuard and MUST be
dropped without an answer.

**What the user sees.** `subspace status --json` has `pq_path` per peer (12 §12.2.5): `wireguard`
(this path), `direct` (the exchange's own port) or `relay`, the way the message came that finished
the last exchange (`client/pq/pq.go:552-569,1037-1048`); absent while the pair has no PSK.

### 7.13 Sealed frames, the WireGuard path and compact Delivers together

The three capabilities are independent; each is decided by itself, and all eight combinations occur.

- **`pq-sealed-frames` and `pq-wg-port`** concern the pair, are listed in the peer's map entry, and
  are two answers to two questions: in which framing a message goes, and which ways. A peer that
  lists both is sent sealed frames on every way, WireGuard's path included; one that lists only
  `pq-wg-port` is sent frames in the clear there.
- **`compact-deliver`** (07 §3.16) concerns a node and **one relay**, is agreed at registration, and
  is unknown to the pair. A sealed frame of an exchange that goes through a relay is the payload of
  a Data on channel 2 like any other; the relay hands it to the receiver as a full Deliver or a
  compact one (body kind 1), and what comes out is the same frame, byte for byte.
- At a WireGuard port with all three, the first byte decides alone (§7.12): `0x53` with `0x52` or
  `0x51` after it, `0x80`–`0x8f`, or WireGuard. A compact Deliver never begins like a key-exchange
  frame, and a key-exchange frame **inside** a compact Deliver is not looked at by the socket: it
  goes to the exchange as a relay's delivery (from the peer the relay named, on channel 2), not as
  one from WireGuard's path.
- The exchange's own port (`pq_port`) receives key-exchange frames only; compact Delivers never
  arrive there.

### 7.14 Times well ahead of the receiver, remembered one by one (new in v0.5.22)

Four messages between nodes carry the time they were made at, and a receiver takes each time only once:
the InitAuth (§7.5), WireGuard's handshake initiation on the userspace datapath
([05 §2.5](05-datapath.md)), and the Punch2 and the punch call ([07 §10.1, §10.2](07-relay-protocol.md)).
The receiver keeps a **mark** per sender, the newest time it took, and refuses what isn't newer. (For the
two punch messages it is a window of 1024 values up to the newest.) If every message moved the mark, one
dated a minute ahead would put it a minute ahead, and what the sender dates rightly would be refused for
that minute. So times that are **well ahead** of the receiver's own don't move the mark. They are remembered
one by one, and only they themselves are refused on their account. This section is the home of what the
four have in common (`core/ahead/ahead.go:3-88`; tests `TestTimes`, `TestTimesAreBounded`); the sections
named above have what is particular to each.

```
Well = 10 s;  most = 256

per sender, and for each kind of message by itself:
    mark    the newest time taken that was not well ahead when it came
    ahead   the times taken that were: in order, each once, at most 256

on an authenticated message dated ts, with T = the receiver's own time (03 §5.10):
    1.  the times in ahead that have come (the table says when) are removed from it;
        the latest of them becomes the mark if it is later than the mark
    2.  if ts is not later than the mark, or is in ahead:  refuse
    3.  if ts > T + 10 s:  add ts to ahead;  if there are 257 now, forget the earliest;  the mark stays
        else:              the mark is ts
```

| | InitAuth | WireGuard initiation (userspace) | Punch2, punch call |
|---|---|---|---|
| unit of the time | ns since 1970 | TAI64N | ms since 1970 |
| how far ahead one may be | 1 h for the first of a run, then any | any | 2 min |
| a remembered time has come when it is | more than 2 min before `T` | not later than `T` | 2 min or more before `T` |
| also refused | one more than 2 min off `T`, before or after, that isn't later than all in `ahead` | one more than 2 min ahead that isn't later than all in `ahead` | — |
| when the receiver's own time had been ahead, and the mark with it | the mark joins `ahead` once it is more than 2 min 5 s ahead and an unskewed InitAuth comes (§7.5) | it joins `ahead` once it is more than 2 min 10 s ahead (05 §2.5) | the window's newest joins `ahead` once it is more than 2 min 5 s ahead (07 §10.1) |

10 s is more than the times of two nodes that keep the mesh's time differ by (03 §5.10), so between such
nodes every message moves the mark, and none is taken that was sent before the last one taken (in the punches'
window: 1024 ms or more before it). 256 is more
than a peer whose time is 2 minutes ahead has messages taken in the 4 minutes until they have come. All of
it is in memory only.

**What a receiver does.** It MUST NOT take a message whose time it has taken from that sender before (the
exceptions are those of each message: the copies of §7.5, and what 05 §2.5 and 07 §10.1 say of a receiver's
clock that was ahead). It SHOULD keep the times that are more than 10 s ahead of its own apart from the
mark, as above, with room for at least 256. One that lets every message move its mark, as upstream did up
to v0.5.21, interoperates; what it loses is a peer whose clock was up to 2 minutes ahead and is right
again: it refuses that peer until the peer's times have passed the mark.

**What a sender may rely on.** Once a node's clock has been put right, a receiver that follows this section
takes its next message, whatever the node had sent dated ahead (one that has started again since, and forgotten
what it sent, waits 10 s at the most: a time up to 10 s ahead did move the mark). A sender can't tell such a
receiver from another, so the rules for the times it sends stay as they were: each later than the one before, also after
its clock was set back by up to 2 min 10 s (§3.4, 07 §10.1; for WireGuard's timestamps 05 §2.5).

---

## 8. Requirements for a from-scratch implementation (normative)

A client interoperating with v0.6.0 peers:

1. MUST implement §2.1–§2.5 and §2.7 bit-exactly as far as keyx and map verification use them
   (tags, the length-prefixed hash, HKDF-SHA-512 with the suite-name prefix, the hybrid KEM and
   its combiner, hybrid signature verification), and §3–§6 bit-exactly (message layouts, suite
   id, KDF infos, transcript, InitAuth key and MAC, framing, fragment counts). SLH-DSA (§2.6) is
   not needed. The tagged form (§3.5, §4.3, §5.5) is needed, bit-exactly, by a client that lists
   `pq-resp-tag` or sends an Init2 (items 16–18).
2. MUST generate its static key as an sx1 KEM key, keep the 130-byte private encoding, and enroll
   with the 1701-byte public half (`02` §2).
3. MUST listen for SQ frames on UDP `pq_port` (report it in sync; peers send to
   `endpoint address : pq_port`) and accept/answer them over relay channel 2.
4. MUST, as responder, install the PSK only after a valid Conf, and answer it with the Ack;
   SHOULD re-send the same Ack for a byte-identical retransmitted Conf for ≥ 10 s, a bounded
   number of times.
5. MUST, as initiator, send Conf after a valid Resp and resend it until an Ack arrives (every 1 s,
   5 times total), and install the PSK on the Ack. SHOULD also send the Conf to every other path
   the same Resp arrives on.
6. MUST follow the tie-break of §7.3: the lower WireGuard key's exchange wins **for as long as it
   is in flight (Init pending or Conf outstanding)**; while it is, the lower-key side MUST NOT
   answer the peer's Init and MUST NOT install on the peer's Conf; the higher-key side answers the
   lower-key side's Init even while its own is pending, and on accepting that exchange's Conf
   abandons its own entirely; a side whose exchange completes drops the peer's Inits it answered
   meanwhile. Otherwise simultaneous exchanges can install different PSKs.
7. MUST NOT use a zero PSK; MUST stop using a PSK older than **150 s** (fail closed: install a
   random one) and then MUST stop using WireGuard sessions agreed under the ended PSK (§7.6).
8. SHOULD initiate when it has no PSK, and every **30 s** if designated; SHOULD, if not
   designated, start the rotation itself when the PSK is 38 s old. MUST answer an Init within
   ~5 s (an upstream initiator replaces its pending Init 5 s later during its first retries). A
   client that rotates more slowly than 30 s still interoperates but leaves the rotation to its
   peers; one that cannot complete an exchange at least every 150 s loses its tunnels.
9. MUST wrap **every** Init in InitAuth (§3.4), exactly 3486 bytes, with a `ts` read for each
   attempt and later than the one before, except after the correction of §3.4 (the last one more
   than 2 min 10 s ahead): a peer takes only a `ts` newer than the last it took, but for those that
   were well ahead of the peer's own time (§7.14). The
   time SHOULD be the mesh's (03 §5.10), and MAY be the system's clock; how to choose it is in §3.4.
   A peer that has taken none of its InitAuths since it started takes only one within **1 hour** of
   its own time (a peer at v0.5.16 or earlier: always only within 2 minutes), and an upstream peer
   logs a warning beyond 2 minutes (§7.5). MUST send the same message on every path of one attempt.
   MUST NOT answer a bare Init.
10. MUST accept a valid InitAuth from any peer at any time by the rules of §7.5: exactly 3486 bytes;
    a MAC that matches a peer; a `ts` below 2^63; the first one taken from that peer since the
    client started within ±1 h of its own time, after that **any strictly newer `ts`**, however far
    the clocks are apart; those that were well ahead kept apart from the mark (§7.14; a SHOULD, item 33),
    and a mark that is itself ahead dropped as §7.5 says; an inner
    Init whose identity is the MAC's peer. A client MUST NOT refuse an InitAuth of a peer it has
    already taken one from only because `ts` is more than 2 minutes off: that ends the PSKs of a
    pair whose clocks drift apart. It MUST check the size, the MAC, the time and the replay rule, in
    that order, before any KEM operation; SHOULD answer copies of an accepted InitAuth arriving on
    other paths with the same Resp, once per source, for 10 s (upstream relies on it when one path
    works in only one direction).
11. MUST accept messages cut at 1200 as well as at 1100 from any peer (§6.1); SHOULD send the
    1200-byte cut only to peers marked by `caps` (§7.2), and SHOULD cut a Resp the way its Init
    arrived. Whether an answer goes sealed or in the clear is not a choice (item 25), nor is its form,
    Resp or Resp2 (item 16).
12. SHOULD apply comparable DoS limits: one new Init per peer per second (but see item 29), a
    bounded search for an Init's sender, reassembly bounded per source (an address and port a peer
    is known at for itself; anything else per network, not per address:port) with room kept apart
    for the addresses and ports peers are known at, for other ports of those addresses and for the
    rest (§6.2), sealed frames in tables of their own if it takes them (§6.4), budgets for Resp
    checks per peer, per source and **across all peers** (§7.4), bounded copies and re-Acks, and the
    relay budgets of §7.8.
13. SHOULD back off retries toward a peer that doesn't answer (§7.4) and restart them when the
    peer shows itself; SHOULD NOT leave an exchange to a relay path alone while the peer has
    direct addresses (§7.8), WireGuard's direct path among them if both have `pq-wg-port`.
14. MUST NOT move a peer's relay path on a relayed message that the relay attributed to another
    peer's virtual address (§7.8).
15. MUST keep its PQ socket off an exit tunnel if it implements exit nodes (§6.3; `05` §12).
16. MUST NOT list `pq-resp-tag` in its sync requests unless it (a) answers an acceptable InitAuth
    that carries an Init2 with a Resp2 (§3.5), under every rule that holds for an Init (§7.5),
    and (b) makes way as the designated side (§7.10.3). A client that lists it MUST still answer
    an Init with a Resp. A client that does not implement the form MUST leave an Init2
    unanswered and MUST ignore `pq-resp-tag` in its peers' `caps`; it interoperates unchanged,
    with Init and Resp (§7.10.5).
17. If it sends Init2s: MUST send them only to peers whose entry in the applied map lists
    `pq-resp-tag`, and to such a peer SHOULD send nothing else; MUST accept for an exchange only
    the form it asked for, and for an Init2 only a 3477-byte Resp2 whose `resp_tag` verifies
    (§5.3); MUST NOT fall back to an Init because Init2s drew no answer (§7.10.2). SHOULD check
    the form and the tag before counting a response against any budget and before any KEM work
    (§5.5, §7.4). Sending Init2 to peers that list the cap is RECOMMENDED: it is what keeps
    responses nobody made from using up an exchange's checks.
18. MUST accept type `0x16` in three or four fragments if it sends Init2s, and an InitAuth whose
    inner type is `0x15` if it lists `pq-resp-tag` (§6.2, §7.5).
19. SHOULD, where it holds the higher key toward a peer whose entry does not list `pq-resp-tag`,
    hold back a second attempt into an exchange of the peer's (§7.10.4).
20. (v0.5.18) MUST NOT, as responder, install a PSK on a Conf for an exchange that is not the
    newest it answered for that peer, and SHOULD drop a peer's other answered exchanges when one
    of them is confirmed (§7.5).
21. (v0.5.18) SHOULD NOT let the first fragment that arrives for a place of a message decide the
    message: keep a differing one beside it and let the message's own check choose (§6.2). A
    client that keeps only the first interoperates, and can be kept from completing exchanges by
    whoever sees its peers' message ids.
22. (v0.5.18) SHOULD send a rotation's Init to a single address only when something other than a
    message of the exchange says the peer is there (§7.8).
23. (v0.5.18) If it signs with sx1 (a coordinator): SHOULD emit the ECDSA half with low `s`.
    Every verifier MUST go on accepting both (§2.5).
24. (v0.5.19) MUST NOT list `pq-sealed-frames` unless it opens sealed frames and answers them sealed
    (§6.4, §7.11), nor `pq-wg-port` unless its WireGuard socket hands key-exchange frames to its
    exchange and sends its answers from there (§7.12). A client with neither capability is complete:
    it ignores both names in its peers' `caps`, drops version-2 frames, and MUST NOT let a frame that
    arrives at its WireGuard port confuse its WireGuard.
25. (v0.5.19) If it lists `pq-sealed-frames`: MUST start every exchange with a peer whose entry lists it
    in sealed frames, retries included, and with any other peer in the clear; MUST NOT fall back; MUST
    accept both kinds from everyone; and MUST answer in the kind of the message answered: Resp or Resp2
    as the Init, Conf as the response, Ack as the Conf (§6.1, §7.11).
26. (v0.5.19) If it lists `pq-wg-port`: MUST take a key-exchange frame at the WireGuard port only from the
    direct address of exactly one peer, whatever that peer's entry lists; MUST answer it on the same path;
    and MUST NOT start an exchange there unless the peer's entry lists it, or messages of the peer's came
    by that path in the last completed exchange (§7.8, §7.12). A client that sends frames of the exchange
    from its WireGuard port MUST be able to take them there, whether or not it lists the capability: its
    peers' next exchange may begin there.
27. (v0.5.19) MUST NOT drop a copy of a response because another copy of it is being checked, and
    SHOULD learn the direct address from a response that comes up to 5 s late (§7.4).
28. (put right in v0.5.19) MUST use a new random message id for every message it sends to an address,
    also when it sends the same message again: a receiver ignores a completed id (§6.2).
29. (v0.5.21, changed in v0.5.22) SHOULD NOT have an Init dated from 2 minutes before to 10 s after
    its own time wait for the second that one dated outside of that used up (§7.5).
30. (v0.5.21) MUST NOT install a PSK on a Conf that comes 10 s or more after it answered the Init,
    nor on an Ack that comes 10 s or more after its first Conf, the time asleep counted, and MUST
    check that when the message arrives (§7.4, §7.5).
31. (v0.5.21) MUST NOT let a time wrap around: it refuses a `ts` of 2^63 or more, and a clock
    outside the range of `ts` gives the first or the last value (§3.4, §7.5).
32. (v0.5.21) If it takes sealed frames: SHOULD count messages in assembly per source and sender
    (§6.4).
33. (v0.5.22) SHOULD take an InitAuth dated more than 10 s ahead of its own time without moving the
    peer's replay mark, and remember the times of such ones by themselves, at least 256 per peer, until
    they are more than 2 minutes past (§7.5, §7.14). In any case it MUST NOT take the same `ts` of a
    peer twice, but for the copies of §7.5.

---

## 9. Test vectors

Three generators (§9.1 to §9.3), each an **independent re-implementation** with the Go 1.27 standard
library (the first two derandomized with `crypto/mlkem/mlkemtest.Encapsulate1024(ek, m)` and fixed P-521 ephemeral
scalars), cross-checked against the unmodified v0.6.0 code imported read-only. Run `go run .`
in the directory with the `replace` in its `go.mod` pointing at an upstream checkout of
`3724ec6` (tag `v0.6.0`); the output must equal `expected-output.txt` byte for byte. (The
generators' `go.mod` files say `go 1.27.5`, as upstream's does since v0.5.18.) (On
Windows, check the checkout out without line-ending conversion.) The inputs are printed in
full, so any implementation can reproduce the values without the generators.

**Compared with v0.5.22, v0.5.21, v0.5.20 and v0.5.19:** the outputs of all three are byte-for-byte the same
(re-run for this contract against tag `v0.6.0`, on darwin/arm64): the messages, the key
schedule, both kinds of frames and the live checks of a responder and an initiator did not change.
The rules that are new in v0.5.21 (the mesh's time, the late Conf and Ack, the second Init in a
second) and in v0.5.22 (times well ahead, §7.14) are rules of time and have no vectors; upstream tests
them in `client/pq/inittime_test.go`, `client/pq/harden_test.go:510-596`, `client/pq/ahead_test.go`,
`core/ahead/ahead_test.go` and `client/meshtime`. The live responder and initiator of the
generators are given no mesh's time and go by the system's clock (`client/pq/auth.go:242-257`).

**Compared with v0.5.18:** the outputs of `suite` and `keyx` are the same. The frames of version 2
came with v0.5.19 and have vectors of their own, [`vectors/sealed`](vectors/sealed/), §9.3.

**Compared with v0.5.17:** the same again: in particular the live responder and initiator checks pass
unchanged with the confirmation rule and the reassembly of v0.5.18 (§6.2, §7.5), and the suite's
known-answer signature and the signed map still verify (verification takes either `s`, §2.5).
The low-`s` rule itself has no vector here: signatures are randomized, and upstream tests it
(`core/crypto/suite/suite_test.go`).

**Compared with v0.5.16:** `vectors/suite/expected-output.txt` is byte-for-byte the same.
`vectors/keyx/expected-output.txt` differs in two lines of the live responder check, both from
the new timestamp rules of §7.5: the InitAuth that gets no answer is now **2 hours** old (it was
3 minutes old, which a v0.5.17 responder takes as the first Init of a run), and one line is
added: after an exchange has been taken, an InitAuth dated 3 minutes **ahead** is answered, and
the next one, dated now and so older than it, is taken as well (the exchange that follows it in
the output). Every other line is unchanged; a v0.5.16 responder fails the new line.

**Compared with v0.6.0-next:** `vectors/suite/expected-output.txt` is byte-for-byte the same
(only comments in the generator changed). `vectors/keyx/expected-output.txt` keeps all 71 lines
it had, unchanged and in the same order, and has 64 new ones: the tagged form of the same
exchange, upstream's known answers for it, more cross-checks against `core/keyx`, and live
checks of a `client/pq` responder and initiator with Init2 and Resp2. No existing vector
changed.

### 9.1 Suite (`vectors/suite/`)

[`vectors/suite/expected-output.txt`](vectors/suite/expected-output.txt) gives:

- sizes (KEM `ek`/`ct` 1701, `dk` 130; signature public key 2725, tagged 2727, maximum
  signature 4772; root public key 2789);
- `Hash("kat", "a", "b")` with its exact input bytes; a 128-byte `KDF` output for
  info `keyx psk`;
- the KEM known answer of §2.4 with `ss_pq`, `ss_dh` (66 bytes), `ss`, and the full `ek` and `ct`
  in hex — checked against upstream `testdata/sx1_kat.txt`, upstream decapsulation of the
  independent ciphertext, and independent decapsulation of an upstream ciphertext;
- the signature known answer: private key, public key in hex (2725 bytes), the digest `m` for
  context `kat` and message `known answer`, and verification of upstream's stored
  `sx1_sig.hex` (copied into the directory) by the independent verifier and upstream, plus seven
  negative cases (wrong context, wrong message, a flipped bit in either half, a wrong length
  prefix, truncation) that both refuse; each half also verifies on its own as plain ECDSA over
  `m` and plain ML-DSA-87 over `m` with the context;
- the root public key layout and its SHA-256 (upstream known answer);
- a **signed network map**: a NetMap payload (printed as `PAYLOAD`), its sx1 signature
  `netmap.sig.hex` under context `subspace netmap`, the tagged 2727-byte coordinator key
  (starts `00 01 04`), verification by `api.SignedNetMap.Verify` and the independent code, and
  refusal of the payload with one byte added, of the old `subspace-netmap-v1\0` context and of a
  key tagged with suite 2;
- the **coordinator fingerprint** of a test root (`root.der`, an ECDSA P-256 root constrained to
  `mesh.example`) and that key: `C203-5D9A-6BD5-25F0-E610-BF8C-2CF3-9B8D`, equal to
  `api.CoordinatorFingerprint`.

`go run . -fixtures` writes a new `netmap.sig.hex` and `root.der` (randomized; only for a
deliberate change).

### 9.2 keyx (`vectors/keyx/`)

Inputs (`seq(start, n)` = the bytes `start, start+1, …` mod 256; a P-521 scalar `p521(x)` =
`00 ‖ seq(x+1, 65)`, i.e. `seq(x, 66)` with its first byte set to `00`):

| Input | Value |
|---|---|
| WireGuard private key I / R | `seq(0x10, 32)` / `seq(0x30, 32)` |
| `WG_I` | `d89e3bad79437dbed9f843418304f460ff05c7fe81fe4a9577a804cb9367ff66` |
| `WG_R` | `34e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e5847` |
| static `dk` I | `seq(0x40, 64) ‖ p521(0x80)` |
| static `dk` R | `seq(0x80, 64) ‖ p521(0xc0)` |
| ephemeral `dk` | `seq(0xc0, 64) ‖ p521(0xd0)` |
| `sid` | `a0a1a2a3a4a5a6a7` |
| `Encaps(SPK_R)` → `ct_R` | ML-KEM `m` = `seq(0x01, 32)`, P-521 ephemeral `p521(0x11)` |
| `Encaps(epk_I)` → `ct_E` | `m` = `seq(0x21, 32)`, `p521(0x31)` |
| `Encaps(SPK_I)` → `ct_I` | `m` = `seq(0x41, 32)`, `p521(0x51)` |
| InitAuth `ts` | 2026-12-09T00:00:00Z = `1796774400000000000` ns |
| SQ message id | `deadbeef` |

(In this vector `WG_I > WG_R`, so I is *not* the designated initiator; the cryptography does not
depend on that.)

Outputs for the exchange begun with an **Init** (type `0x11`; all in
[`vectors/keyx/expected-output.txt`](vectors/keyx/expected-output.txt)):

| Value | Hex |
|---|---|
| `ss_R` | `9e930d2d1962a2d32c5f265957e47e97be5e07b3e6023059987f622d6d3832cc` |
| `K_id` | `3908c9eab4a9eab51be45e21487807056ba31ffec2f25015b93c5ce683837fdc` |
| `id_ct` (Init bytes 3413..3461) | `d508afabd3e3f21095cfb1dd55b0f3e522ca12fa0488b0a653621ce9efea0b421b07b1217d6f57e111860741c3e03af4` |
| `ss_E` | `1d94fc8615b90c8000f91cb34d245e6e1ba524d4c13cfcdccda0f163dcddb52e` |
| `ss_I` | `5a4f8c5cf6e7eb74cb60bfe2c5d4984f3e94acc500461fa3442f92c4857d8d92` |
| `th` | `e085f933cb625efc2996ec6c54a69475f3e550812fe8351c0d773ec2170eaf878520c829920e661dc67759867a8193456ae2f9fdf7deadfe1a9c5bee13ac030d` |
| **`psk`** | `5946639f85bf75c1d532a9973db4288f353b3875851268111782942469742084` |
| `confirm` | `15a89c96631e2427ad2e30f1440dd08b193341112a8adbc0d4fa3ef73f4ce0e8` |
| Conf | `130001a0a1a2a3a4a5a6a74242cabf2e0d33b37e095427a2d4f584ffcbf0c5659b3594bb011601e033ecfa` |
| Ack | `140001a0a1a2a3a4a5a6a7085f5046ae4cc2ed0f47f14c53fcb9a0248f3fc515f49541b02116fdcec91533` |
| SHA-256(Init), 3461 B | `65407d129ea8f99596065af72b07ea5276044dd3879becc03d3bafccfd99ff9e` |
| SHA-256(Resp), 3445 B | `5abc39e79bf55b48fad057991a1770b6b1ecbec77e9b2bc5b50e50a7dec06da1` |
| `K_auth` (either side) | `7b6c270f1a012cc943cdb77b2422d5157fc5c4dfc2a509913a13a3030b52eff0` (unchanged from v0.5.12: same WG keys) |
| InitAuth bytes 0..25 | `0718ef6ccc0d840000f2cd60f7e3a7522e93b09e532a2c0e58` |
| SHA-256(InitAuth), 3486 B | `b7fc66a61525ac39e9a2cc499273dabbbed279dfa6c1825d4f89477a6c196049` |

The output also lists every SQ frame of the InitAuth, the Resp and the Conf at both cuts (length
and first 12 bytes; e.g. the InitAuth at 1100 is 1109, 1109, 1109 and 195 bytes, at 1200 1209,
1209 and 1095) and the full Init, Resp and InitAuth in hex (`INIT_HEX`, `RESP_HEX`,
`INITAUTH_HEX`).

**The same exchange in the tagged form** (new; section `=== tagged form` of the output). Every
input is as above; the Init's type byte is `0x15` and the answer is a Resp2. `ss_R`, `K_id`,
`ss_E`, `ss_I`, `ct_R`, `ct_E` and `ct_I` are those of the first table, and so are the first 32
bytes of `id_ct`; what follows differs:

| Value | Hex |
|---|---|
| `id_ct` (Init2 bytes 3413..3461) | `d508afabd3e3f21095cfb1dd55b0f3e522ca12fa0488b0a653621ce9efea0b4295a90e5bb32016f3b5abde55de9eb81f` |
| `th` | `6f5253eb40f91478f3f46cee8a1c4142fdd7e61bdd0da042166e6e2bb1ff49992a8315d820e9b56946514b71941fbf72b158d0a39f0a4b73f4033e2a713c64a2` |
| **`psk`** | `35a11ed537a01966741390a1ec65f67e17a9cd5e58bbdbca0bdf72d42ecadca7` |
| `confirm` | `fc7d39b0fa7035c653c8d7455a7c5a3fa3ff9d4b004e8d478ac7d767fb5d9439` |
| `K_resp` (`resp_key`) | `a01d646bc52a437fe0b41fdac6f3dcbd6ed8f69f4e11179bfd0416513653ec33` |
| `Hash("keyx resp tag", body)`, body = Resp2 bytes 0..3445 | `e7988a1f3c9b94a684659f718254d30db75e97e13ca0e3cccaf20e518bb83b4b5898195fbf8b20b1081c0d2bfb4c14970d8ac81005db9caeb27e450280118d96` |
| **`resp_tag`** (Resp2 bytes 3445..3477) | `f975be00f391f178c056cfb679a6fab850bec89ae58dd2717008ab6dfff49331` |
| SHA-256(body), 3445 B | `8fc1019b7da7955382cb5dd64dd71111eb715458d950df9a0bd3ceb88418b3fa` |
| Conf | `130001a0a1a2a3a4a5a6a71dfc2b0a008b97433d80f78a01b1c8baf98b9ce9e6142bc6eb88ad679d0b9971` |
| Ack | `140001a0a1a2a3a4a5a6a70b119dde8ef6f5a88a0aa34af1be0c29eea2db58651fba0dedc116404576f6db` |
| SHA-256(Init2), 3461 B | `3ffcb601bb5ce72f70fb1d49f9c256e2c7996ead43d963bc06a747a1e9718df1` |
| SHA-256(Resp2), 3477 B | `e247c394535aeb1a41059917c635109cec7a07811cb38a7c518f0b5cb07383af` |
| InitAuth bytes 0..25 (same `K_auth` and `ts`, over the Init2) | `0718ef6ccc0d84000067bd1c3c3deb4a23ef0fd8d4a42c566b` |
| SHA-256(InitAuth), 3486 B | `50383fc1112ddb8100a161727b899bed5f60466351e714e2656d61ce6374bd70` |

The output lists the SQ frames of this InitAuth and of the Resp2 at both cuts (the Resp2 at
1100 is 1109, 1109, 1109 and 186 bytes, at 1200 1209, 1209 and 1086) and the full Init2 and
Resp2 in hex (`INIT2_HEX`, `RESP2_HEX`).

**Upstream's known answers** (new; section `=== upstream known answers`). The 14 lines of
upstream `core/keyx/testdata/keyx_kat.txt`, recomputed by the independent code from the inputs
of upstream `TestKnownAnswers` (`core/keyx/keyx_test.go:526-591`) and compared with the file's
content, which the generator carries. None of those inputs is a real key or ciphertext, so the
vector exercises the transcript, the key schedule and the tag only: `WG_I` = `seq(0x01, 32)`,
`WG_R` = `seq(0x02, 32)`, `SPK_I` = `seq(0x10, 1701)`, `SPK_R` = `seq(0x20, 1701)`,
`sid` = `seq(0xa0, 8)`, Init2 = `15 00 01 ‖ sid ‖ seq(0x30, 3450)`, `ct_E` = `seq(0x40, 1701)`,
`ct_I` = `seq(0x50, 1701)`, `ss_E` = `seq(0x60, 32)`, `ss_R` = `seq(0x70, 32)`,
`ss_I` = `seq(0x80, 32)`. From these: `K_resp` =
`bdfddb55defcdf679a6adf848b059eb6a38674b6dceee504baf15fff1f4fd2dd`, `resp_tag` =
`bc9201fdee31d0a672ce0c7fe612a678e5071d933c17b6ee0c0ced66812fb15b`, `psk` =
`f04512e4d650ff9f82c1c5645617526a75832a1df118e8a4b162f56f000da8df`; with the type byte of the
Init set to `0x11` and nothing else changed, `psk` =
`fa4d071b29e57d33877f6262a05de06faa12ee8d490c9c863cd232a2464d45f1` (`init1_psk`).

Cross-checks the generator runs (and prints) against v0.6.0:

- independent initiator → real `keyx` `Respond` (identifies `WG_I`) → independent finish of the
  real Resp: same PSK, real `CheckConf` accepts the independent Conf, real `Ack()` equals the
  independent one;
- real `Initiate` → independent responder → real `Finish`: same PSK, real `CheckAck` accepts the
  independent Ack; a Resp with one bit of `confirm` flipped is refused and the genuine one still
  finishes the same exchange (§5.3);
- a live `client/pq` responder (`pq.New` on 127.0.0.1 with R's keys, peer I): it answers nothing
  to a bare Init (`0x11`), to an InitAuth with one MAC bit flipped, or to one timestamped 2
  hours ago; answers a fresh independent InitAuth cut at 1100 with a Resp in **four**
  fragments, a copy from a second source with the byte-identical Resp, accepts the Conf, Acks
  and installs the same PSK; and answers an InitAuth cut at 1200 with a Resp in **three**
  fragments and completes that exchange too.

New for the tagged form:

- independent Init2 → real `Respond`: a Resp2 of 3477 bytes whose tag the independent code
  accepts → independent finish: same PSK, real `CheckConf` accepts the independent Conf, real
  `Ack()` equals the independent one;
- real `Initiate2` → independent responder → real `PreCheck` and `Finish`: same PSK, real
  `CheckAck` accepts the independent Ack;
- real `PreCheck` and `Finish` both refuse, and the exchange still finishes with the genuine
  Resp2 afterwards: a Resp2 with one bit flipped in the tag, in `ct_E`, in `confirm` or in the
  session id, and the same response without its tag under type `0x12`; and for an exchange
  begun with an Init, a Resp2 (type `0x16`, with a tag made as §4.3 says) is refused and the
  genuine Resp still finishes;
- the live `client/pq` responder above, **whose peer entry does not list the capability**:
  it answers nothing to a bare Init2 (`0x15`); answers an InitAuth carrying an Init2 cut at
  1100 with a Resp2 (3477 bytes, tag valid) in **four** fragments, a copy from a second source
  with the byte-identical Resp2, accepts the Conf, Acks and installs the same PSK; and answers
  one cut at 1200 with a Resp2 in **three** fragments and completes that exchange too;
- a live `client/pq` **initiator** (`pq.New` with I's keys; its peer R is the independent code
  on a UDP socket). With `RespTag` set for R it sends an InitAuth with a valid MAC and a
  current timestamp that carries an Init2, in four fragments; it sends no Conf for the
  independent Resp2 with one tag bit flipped, nor for the same response as a Resp (type `0x12`,
  no tag); it answers the genuine Resp2 with the expected Conf and, on the Ack, installs the
  same PSK. With `RespTag` not set it sends an Init (`0x11`), sends no Conf for the response
  dressed as a Resp2, and completes with the independent Resp.

### 9.3 Sealed frames (`vectors/sealed/`, new in v0.5.19)

The WireGuard keys are those of §9.2, here called A (`seq(0x10, 32)`) and B (`seq(0x30, 32)`); B's
public key is the lower one. [`vectors/sealed/expected-output.txt`](vectors/sealed/expected-output.txt)
gives, computed from the text of §6.4 with the Go standard library (ChaCha20-Poly1305 is written out in
`aead.go`):

- the keys of the pair: `ss`, the salt, the 128 bytes of key material and the four keys cut from them,
  two for each direction;
- a message of 3486 bytes sealed by A in three frames (1215, 1215, 1161 bytes, message id `a0…aa`) and in
  four (1135, 1135, 1135, 221, id `b0…ba`), and a 43-byte Conf sealed by B in one of 78 bytes, each frame
  with its nonce, hint, header, tag and SHA-256s. The long message is filler: the vector is about the
  frames;
- frames that a receiver must refuse, each with the check that refuses it (version, length, hint, AEAD,
  index and count): altered in one place, sealed with the keys of the other direction, or properly sealed
  with a count, index or length that §6.4 does not allow.

Checks against v0.6.0 that it runs and prints (they bind ephemeral ports on 127.0.0.1 and take about 15 s):
a live `client/pq` responder answers none of the altered InitAuths, and answers a sealed one with a
sealed Resp2 in the cut the Init had, a sealed Ack and the same PSK, although its map says nothing of the
initiator's capability; a live initiator whose peer lists `pq-sealed-frames` sends its InitAuth sealed,
in the cut the peer takes, and nothing in the clear; and with `pq-wg-port` and a direct WireGuard path
the InitAuth goes there among other ways and the exchange ends there (§7.12). Each of those frames also comes out unchanged as the payload of
a compact Deliver (`07` §3.16).

The v0.5.12 `vectors/pqpsk/` vector does not apply to this network and was removed.

---

## 10. Compatibility (informative)

There is **no compatibility with the exchange of the old network** (v0.5.12 and before:
`core/pqpsk`, removed from upstream by the redesign that v0.6.0-next first described and that
the releases since v0.5.15 are of). A node of the old network and one of this network never
complete an exchange:

- every message differs: the old types 3–6 (and 1–2) are dropped at reassembly by today's nodes,
  and the old nodes drop `0x11`–`0x14` the same way; the InitAuth envelope has the same type
  byte and layout, but its inner Init is refused by the other side's type check;
- message sizes and fragment counts differ (an InitAuth was 2354 bytes in three or two
  fragments; it is 3486 in four or three, which a v0.5.x receiver's count check refuses);
- static keys differ in kind and size (ML-KEM-768, 1184 bytes, against sx1, 1701 bytes), and a
  v0.5.x coordinator refuses an sx1 key at enrollment, as the master refuses an ML-KEM-768 key
  ("bad static KEM public key", `02` §3).

In practice the two never meet: nodes of the old network can't verify a map of this one (`04`
§10) or reach the master (`01` §5), and a client's state from the old network is discarded on
load (`12` §12.5). What is still shared with v0.5.12, and only as a matter of format: the SQ
frame header (version byte 1), the InitAuth envelope and its key, the PQ port `wg_port + 1` and
relay channel 2.

The code keeps two version-dependent choices from v0.5.x: the fragment cut
(§6.1, by caps or by a `client_version` of v0.5.8 or later, §7.2) and Punch2 (`07`). On the live network
every peer gets both caps (§7.2), so neither ever picks the old way.

**With v0.6.0-next clients (and upstream `2b5e305`) there is full compatibility.** Such a
client does not report `pq-resp-tag`, so no map lists it for that client and every exchange
with it uses Init and Resp exactly as that contract describes; it never receives type `0x15` or
`0x16` (§7.10.5). What a peer since v0.5.16 does differently toward it is local: it makes way where
it is the designated side (§7.10.3), holds back a second crossing attempt where it is not
(§7.10.4), checks the form of a response before its budgets (§7.4) and counts reassemblies in
three pools (§6.2). A later client under a master from before the capability gets no
`pq-resp-tag` in its maps and uses Init and Resp with every peer.

**v0.6.0 with v0.5.22 and earlier: full compatibility.** Nothing on the wire changed, and no capability tells them apart. An
earlier designated peer gets an Init 2 s before it would have sent its own, and answers it; an earlier peer behind a relay
gets a rotation's Init at one of its direct addresses instead of three.

**v0.5.22 with v0.5.21 and earlier: full compatibility.** Nothing on the wire changed, and no capability
tells them apart. What a v0.5.22 node does differently is local to it as a receiver: an Init dated more than
10 s ahead of its time no longer moves its mark (§7.5, §7.14), so an earlier node whose clock was ahead is
heard as soon as that clock is right. The other way round an earlier receiver still refuses a node, of any
release, until its times have passed the mark, or the mark is more than 2 min 5 s ahead (2 minutes before
v0.5.21; upstream `TestPairsWithTheRuleBefore`).

**v0.5.21 with v0.5.20 and earlier: full compatibility.** Nothing on the wire changed, and no
capability tells the two apart. What a v0.5.21 node does differently is local: it dates its Inits
and checks its peers' by the mesh's time, where an earlier one takes its system's clock. The two
agree while the earlier node's clock is within 2 minutes of the coordinator's, and beyond that by
the rules that hold for any two clocks that differ (§7.5): what an earlier node with a wrong clock
may notice is that the first Init it sends to a peer that has just started is refused if it is more
than an hour off the coordinator's time. An earlier responder forgets a mark that is 2 minutes
ahead, not 2 min 5 s, so the times a v0.5.21 initiator sends after a correction are taken by it too.
The other rules of v0.5.21 (§7.4, §7.5) ask nothing of a peer.

**v0.5.20 with v0.5.19: the same exchange**, to the byte and the timer. What follows about v0.5.19 holds
for v0.5.20 to v0.6.0.

**v0.5.19 with v0.5.18 and earlier: full compatibility.** An earlier client lists neither
`pq-sealed-frames` nor `pq-wg-port`, so no peer starts a sealed exchange with it or sends its
WireGuard port a key-exchange frame, and its own frames in the clear are taken and answered in the
clear, as it expects. A coordinator before v0.5.19 passes neither name on, and every pair under it
does as v0.5.18 did. What a v0.5.19 node does differently toward an earlier one is local: it drops a
type-7 message that is not 3486 bytes long before it computes a MAC (no release ever sent one), it
checks copies of a response in turn, and it learns the direct way from a late one (§7.4). The other
way round nothing needs those rules of its peer. Rollbacks and maps that lag: §7.11.

**v0.5.18 with v0.5.17 and earlier: full compatibility.** Nothing on the wire changed. What a
v0.5.18 node does differently is local to it: as responder it gives no Ack to a Conf for an
exchange it answered before a newer one of the same peer (an earlier responder installed on
it); as receiver it tries the alternative fragments (an earlier one kept the first); as
initiator it sends a rotation to every path where nothing vouches for the last direct address
(an earlier one sent a single Init). An earlier peer notices none of it except in what an
interfering party can no longer do.

Version names in this chapter: `v0.5.8` in the fragment rule is a release of the old network
whose version numbers the caps logic still compares against; `v0.5.12` is the old network's last
contract; `v0.6.0-next` is the previous contract of this network (upstream `fded081`), which
upstream never tagged; `v0.5.15` and `v0.5.16` are the first tags on this network (v0.5.16 was its
first signed client release, `10`), and both order after every version of the old network under
`release.Compare`.

## 11. Docs vs code

- Note: `docs/spec.md` §2 describes sx1 and the keyx exchange as this chapter does: the
  algorithms and key sizes, the four messages, `Rotate` 30 s and `MaxAge` 150 s
  (`core/keyx/keyx.go:55-59`), the fragment sizes, the authenticated Init and the budgets of
  §7; §10 ("Key exchange details") adds the fragment and path rules of §6.1 and §7.8. The
  differences, and what it leaves out, are below. This chapter follows the code
  (`core/crypto/suite`, `core/keyx`, `client/pq`).
- Note: `docs/spec.md` §2 now describes Init2 and Resp2 (the type bytes, the two KDF calls of
  §4.3, "answered in kind", no falling back), the pre-check before the response budget, the
  three reassembly pools and making way, and its §10 the `pq-resp-tag` capability
  (`docs/spec.md:230,245-246,251,774`). It agrees with the code. It gives the sizes and offsets
  of neither message, and writes the KDF calls without their lengths (32 bytes each) and
  without saying that the session id and the body hash are the HKDF **salt** (§4.3).
- Note: `docs/spec.md` §2 says the lower-key side makes way when its exchange "has drawn no
  response by the time its retry is due (5 s)" and an Init of the peer's was left unanswered. In
  the code the moment is whenever the next attempt is due, which is 5 s during the quick
  retries, 1.5 s after a kick and later under backoff, and a dropped Conf of the peer's counts
  like an unanswered Init (§7.10.3; `client/pq/pq.go:1258-1311,1830`).
- Note: the comment on `api.PeerCapPQLargeFragments` still says "the two-fragment PQ message
  form" (`core/api/api.go:617-619`), a count from the old network's sizes; under sx1 the cut at
  1200 makes three fragments (§6.1).
- Note: the comment in `handle` says "A bare Init2, which clients older than v0.3.0 sent, is
  not handled" (`client/pq/pq.go:1544-1548`). That "Init2" is the old network's unauthenticated
  message, not the type `0x15` of §3.5; a bare `0x15` is dropped at reassembly like a bare
  `0x11`.
- (v0.5.20) `docs/spec.md` §2 ("The crypto module") now says of the suite id what the code does (before, that
  all encoded values were tagged): the coordinator identity public key and its sealed private key are
  tagged, a node's static KEM key and a map signature travel untagged, and keyx messages carry
  the suite id as a field of their header (§2.1; `core/crypto/suite/suite.go:157-162`,
  `core/keyx/keyx.go:167-171`, `core/api/api.go:294-305`).
- Note: `docs/spec.md` §2 writes `psk = HKDF-SHA-512(ss_E ‖ ss_R ‖ ss_I, transcript)`; in the
  code the transcript hash is the HKDF **salt**, the info is `subspace-sx1 keyx psk`, and 128
  bytes are derived: the PSK and three tags (§4.2; `core/keyx/keyx.go:311-328`).
- Note: `docs/spec.md` §2 says the exchange "has its own UDP port"; the code uses
  `wg_port + 1`, and relay channel 2 through a relay (§6.3).
- Note: the package comment of `core/crypto/suite` says root signatures are for the root CA,
  the release key and the master's identity; at v0.6.0 none uses them: the root CA is X.509
  ECDSA P-256, releases are Ed25519 + ML-DSA-65 (`10`), and the identity key is an everyday
  sx1 key (`master/ca/ca.go:231-246`). `docs/spec.md` §2 says the same ("not used yet"), and
  `docs/deploy-next.md` ("Not done yet") that relay tickets and midway sign-in assertions
  still use Ed25519.
- (v0.5.20) `docs/spec.md:243` has the clock rule of §7.5 (up to v0.5.19 it spoke of a window of ±2
  minutes, which the code has not had since v0.5.17): the first Init taken from a peer after a start
  must be dated within an hour of the receiver's time, any newer one is taken after it, and a
  high-water mark too far ahead stops counting. Since v0.5.21 it says by which clock, and how far:
  the mesh's time, and 2 minutes and 5 seconds (`client/pq/auth.go:439-460`).
- Note: `docs/spec.md` §2 describes the authenticated Init in prose (an HMAC keyed from the X25519
  static-static secret of the two WireGuard keys, the lookup budgets); the type byte 7, the field order, the HKDF salt/info, the MAC input
  `WG_I ‖ ts ‖ Init` and the answer-every-path rule exist only in code (`client/pq/auth.go`,
  `client/pq/pq.go`) and here (§3.4, §7).
- Note: the JSON fields and Go names still say ML-KEM (`mlkem_static_pubkey`,
  `mlkem_static_sha256`, `Peer.MLKEMStatic`, `NeedKEM`'s comment) although they carry sx1 keys;
  `docs/spec.md` §3 (data model) notes the same ("name kept from before").
- Note: the comments in `client/pq/pq.go` still speak of "InitConf" and of clients before v0.5.8;
  the wire names are Conf and Ack (`core/keyx`).
- (Closed in v0.5.18.) The `awaiting` cap comment said "keep the newest few" while the code
  evicted an arbitrary entry; the code now evicts the one answered longest ago
  (`client/pq/pq.go:1704-1716`).
- Note (v0.5.18): `docs/spec.md` §2 was extended with the code and agrees with it: signing "gives
  the ECDSA half an s no larger than half the group order; verification still accepts either"
  (§2.5); two different fragments for one place are both kept, "up to two extra, and for 2 s
  after the message was complete" (§6.2); a rotation's first Init goes to the last direct
  address only "if the map lists the peer at that address or its WireGuard packets come from
  there" (§7.8). The spec does not mention that only the newest answered exchange is confirmed
  (§7.5), nor the limits of 4 messages per assembly and 16 kept assemblies per pool.
- Note (v0.5.19): `docs/spec.md` was extended with the code and agrees with it: the exchange on
  WireGuard's direct path (`docs/spec.md:238`, §7.12), the sizes and cuts (`docs/spec.md:239,784`),
  sealed frames with their keys, hint and budgets (`docs/spec.md:240-241`, §6.4, §7.11), an Init "of
  another size, is never answered" (`docs/spec.md:243`, §3.4), the pools for sealed frames
  (`docs/spec.md:246`), WireGuard's path among the addresses of an attempt and its use after a sleep
  (`docs/spec.md:252`, §7.8), the two peer capabilities (`docs/spec.md:774`) and the late copy of a
  response, "up to 5 s afterwards" (`docs/spec.md:785`, §7.4). It leaves out: that a Conf and an Ack
  follow the framing of the message they answer; that WireGuard's path counts among the addresses a peer
  is known at (`docs/spec.md:246` names the map, the last direct address, the last message's source and
  the relay); and the order in which the messages of one assembly are tried (§6.2).
- (v0.5.20) `docs/spec.md:789` now says how ages count sleep as the code has it since v0.5.17: the wall clock's
  difference only as far as a clock that runs during sleep bears it out, so that a step of the wall clock ages nothing
  (§7.1; `core/wireguard/noise.go:54-76`).
- Note (v0.5.21): `docs/spec.md` was changed with the code and agrees with it: the SLH-DSA half
  computed twice (`docs/spec.md:195`, §2.6); a Conf or an Ack after 10 s, sleep counted, installs
  nothing (`docs/spec.md:228`, §7.4, §7.5); the time of an Init, its range and both windows
  (`docs/spec.md:243`, §3.4, §7.5); the Init that doesn't wait (`docs/spec.md:244`, §7.5); sealed
  messages counted "per source and sender" (`docs/spec.md:246`, §6.4); and a section on the mesh's
  time (`docs/spec.md:807-814`, 03 §5.10). It leaves out that the initiator's 10 s count from its
  first Conf. `docs/operations.md:647-648` explains the warnings a node logs about its clock and the
  coordinator's.
- (v0.5.22) `docs/spec.md` was changed with the code and agrees with it: an Init dated more than 10 s
  ahead "doesn't move the mark", up to 256 such times are remembered "until 2 minutes after they have
  come" (`docs/spec.md:243`; §7.5, §7.14), and an Init dated from 2 minutes before the node's time to
  10 s after it doesn't wait for one that was not (`docs/spec.md:244`, §7.5). It leaves out that an
  Init more than 2 minutes off is held against all the remembered ones. That a daemon that was killed
  "leaves no such time" (`docs/spec.md:810`) is now so: the saved time is removed when it is read
  (`client/meshtime/file.go:16-34`; 03 §5.10). `docs/spec.md:240` now says that the budget for hints of
  sealed frames is "one for the whole node" (§6.4), as it was.

## 12. Open questions

- `minInitInterval` is checked against `lastInit` before the Init is decrypted, and a later
  failure (decryption, identity mismatch, tie-break) still uses up that second (since v0.5.21 an
  Init that isn't dated now uses it up only for others that aren't, §7.5). A local DoS choice, not wire behaviour.
- A Resp or Conf is matched to a peer by `sid` alone before its tag is checked, and for a Resp
  only the last peer with that pending `sid` is tried; two peers' pending exchanges sharing an
  8-byte random `sid` is not a practical case. (The same holds for a Resp2: the pre-check of
  §5.5 runs against that one peer's exchange.)
- The relay budgets (§7.8) refill one token per 10 s with bursts of 3–4. With rotations every
  30 s, a pair whose exchanges run only through a relay and need several retries can spend a
  budget faster than before (when rotations were 120 s apart); not observed, and the direct paths
  are unaffected.
- The suite id is checked per message, but every node uses `DefaultSuite`; how a network would
  move to a second suite (keys and maps of two suites at once) is not specified upstream.
- `yieldedAt` is not cleared when an exchange completes, so for the rest of the 14 s after
  making way a renewal asked for by the daemon (§7.9) waits. Local timing, at most 14 s.
- A master puts `pq-resp-tag` on an entry from the last report it holds; a client put back to a
  release without the form keeps the cap in its peers' maps until its next report is applied.
  §7.10.2 says what the pair does meanwhile. The same holds for `pq-sealed-frames` and
  `pq-wg-port` (§7.11, §7.12). How long that can last is a property of the sync
  protocol (`03`), not of this chapter.
- Whether a node whose own entry lacks the cap (its report not yet with the master) should hold
  back from sending Init2 is not a question upstream asks: the form it sends follows the
  peer's entry only, and an upstream peer answers an Init2 whatever its map says.
