<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.17 — interface contract

This directory specifies every externally observable interface of subspace as of upstream tag
**`v0.5.17`** (commit `3819414` on branch `main`): wire formats, HTTP APIs, cryptographic
protocols, certificate profiles, timers, local interfaces and the behavior each component must
exhibit so that an independently built client, coordinator (`master`), relay or gate (`midway`)
interoperates with the real v0.5.17 implementations of the others.

v0.5.17 is the third release of the redesigned network (tags `v0.5.15`, `v0.5.16`, `v0.5.17`).
It is six commits after v0.5.16, whose contract, [`../v0.5.16/`](../v0.5.16/README.md), lists
everything that changed before (its §4, back to v0.6.0-next). This one is a later state of the
same network: §4 lists what changed since v0.5.16 and nothing older. Upstream calls the six
commits "round-10 fixes": relay preference, punch rounds, clock-safe PQ key ages; with them come
two fixes outside that round, one to version gates and one to reserved names.

**Version names.** As in the v0.5.16 contract: "v0.5.14 and earlier" (or "the old network")
means the design that tags up to `v0.5.14` carry; there is **no compatibility** with it in either
direction. The contract named v0.6.0-next is older than v0.5.16 and v0.5.17 despite its number.

## 1. Release identity

| Item | Value |
|---|---|
| Contract name | `v0.5.17` |
| Upstream commit | `3819414` (`38194140abd599616aea097db4fffabf9e83811a`), tag `v0.5.17` (an **annotated** tag, 2026-12-17T11:40:08Z, "round-10 fixes: relay preference, punch rounds, clock-safe PQ key ages"), on branch `main` |
| Ancestry | `8b04653` (tag `v0.5.16`) → `766e6c3`, `e70ab4e`, `e0ec061`, `c504b7e`, `50506cb` → `3819414` (tag `v0.5.17`); no merges |
| Version string | **`v0.5.17`**, a release `vX.Y.Z` (see `00` §9.2, `10` §3.1). Builds of other commits made by `scripts/deploy-next.sh` link `git describe --tags --always --dirty` into `core.Version` (`v0.5.17-N-g<hash>`, `-dirty` if built from a modified tree); from v0.5.17 the version gates place such a build at its release (§4) |
| Toolchain | Go 1.27.4, `CGO_ENABLED=0`, `-trimpath -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.17"` (`scripts/release.sh:183`) |
| Signed release | **yes**: manifest `version` `v0.5.17`, `sequence` 1797508325, created `2026-12-17T11:52:05Z`, expires `2027-06-15T11:52:05Z`, with `subspace` for darwin/arm64, linux/amd64 and linux/arm64 (`10` §7.2; [`vectors/release/`](vectors/release/)). `master`, `relay` and `midway` are not in the manifest, and there is **no Windows build** in it |

Reference hashes of this contract's build: `git -c core.autocrlf=false archive v0.5.17`, built
outside a repository (`-buildvcs=false`) in an emptied environment (`GOFLAGS=`, `GOENV=off`,
`GOWORK=off`, `GOTOOLCHAIN=local`, `GOPROXY=off`) with the flags above, cross-compiled on
windows/amd64. The three `subspace` hashes **equal** those of the signed manifest, so the
release is reproducible from the tag. None was compared with the binaries running on the live
network (the coordinator, relays and gate were not queried; only the release endpoint was, 10 §4.3).

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `4c8582a800ad383b771cac585025a17d07975acd13c29d406e6af64bf50986f2` |
| `subspace` | linux/amd64 | `3ec92abbfadd6e123dbf196efd8672043a8ef1b66e62ec1540035be304515aea` |
| `subspace` | linux/arm64 | `d86bd0f9f7c0337e98c9bfed7628a4500b8ca7559fa81b9fc7cba81d2e630cd1` |
| `master` | linux/amd64 | `ad51088fa514eec57879388d395d91055ee0ccf0ef87d351d315671c808ea130` |
| `master` | linux/arm64 | `2f5898c65a68c58b28a2417ea69ae27857e0bea9a943cf6c6b867f1b36dab8a9` |
| `relay` | linux/amd64 | `ae32d054ffcb0250a3a10d324e69195cb4ee1072fb361d995cfc4d8aa0e4772f` |
| `relay` | linux/arm64 | `b65e09260c378900c7bfd906a14d862da451f843f1ddb9fe635fffea1f0c4a8c` |
| `midway` | linux/amd64 | `e60792fda41525c8e7923e680f602d8192c0c6686e773c99dad19bbd80e31dfc` |
| `midway` | linux/arm64 | `f35eeffce4bd3cb0c0936dba20a6bb24d124bc84ef3ed1823d34ed85838b4a2b` |

## 2. Documents

| # | Document | Contents |
|---|---|---|
| 00 | [Overview](00-overview.md) | Architecture, trust model, key inventory, naming and reserved names, identifiers, wire encoding conventions (incl. suite-tagged values), HTTP conventions (connection pools, generic errors), capabilities, peer caps and version gates, the version string of a client built elsewhere, compatibility with v0.6.0-next (§9.3) |
| 01 | [PKI](01-pki.md) | CA hierarchy, certificate profiles (mesh TLS certificate for `master.<mesh_domain>`), every TLS connection and its SNI, coordinator fingerprint over the sx1 identity key, revocation, non-X.509 keys (sx1 identity key, Ed25519 ticket, route and SSH keys) and their signing contexts, key sealing |
| 02 | [Enrollment and web](02-enrollment-and-web.md) | Device-code enrollment (sx1 static KEM key, fingerprint, pinned 2727-byte coordinator key), WebAuthn relying party (attestation, key kinds, role rules), bound ceremonies, sessions, registration links, rate limits, full web HTTP surface (incl. `/midway/authorize`) |
| 03 | [Node API](03-node-api.md) | Every node-facing `/api/v1` endpoint, connection pools, SNI, per-node rate limits, sync long-poll and capabilities, renewal, service certificates, client sync loop |
| 04 | [Network map and policy](04-netmap-and-policy.md) | How the master builds each node's map (roles, exit nodes, `caps`); the sx1 map signature and how a client accepts a map; mesh ranges, peers (which peer may hold `0.0.0.0/0`), packet filter, mesh DNS |
| 05 | [Datapath](05-datapath.md) | WireGuard conformance, handshake budgets (and what a client on a stock engine owes), interface, ports, peers, roaming, PSK installation (30 s / 150 s), kernel vs userspace, guards, unreachable routes, sleep and network changes, **exit nodes** (§12) |
| 06 | [Crypto suite and keyx](06-suite-and-keyx.md) | The sx1 suite (P-521 + ML-KEM-1024 KEM, ECDSA P-521 + ML-DSA-87 signature, SLH-DSA root signature, HKDF-SHA-512, ChaCha20-Poly1305, tagged encodings); the keyx PSK exchange (types `0x11`–`0x14`, InitAuth, "SQ" framing, engine timers and budgets); test vectors |
| 07 | [Relay protocol](07-relay-protocol.md) | `relayproto` v2 frames and MACs, bindings, punch probes, node↔relay TLS and UDP, tickets (Ed25519), caps, client path selection |
| 08 | [Relay ↔ coordinator](08-relay-coordinator.md) | Relay tranche and enrollment, `/api/v1/relay/sync`, ticket key and rotation, ticket bundles, denylist, relay state and CLI |
| 09 | [SSH](09-ssh.md) | SSH CAs, certificate profiles, forwarding policy, superadmin access, touch approval, managed and system sshd, `subspace ssh` |
| 10 | [Release and update](10-release-and-update.md) | Signed manifest, release keys (unchanged), version ordering, update endpoints and flow; what the next network serves |
| 11 | [midway](11-midway.md) | Gate config and long-poll, a changed `gate_domain` (§2.4), gate-only socket, assertions, `/midway/authorize`, the sign-in callback `/_midway/callback`, the daemon `gate` call, midway's request handling, coordinator ↔ gate compatibility (§9.1) |
| 12 | [Local interfaces](12-local-interfaces.md) | CLIs of `subspace`, `master` and `relay`, daemon control socket, `Status`, state files (incl. the reset of old-network state), service units |
| 13 | [Coordinator internals](13-coordinator-internals.md) | Data model (roles, exit users), store and journal, `master init`, admin commands (incl. `config set gate_domain`), KEK, TLS and ACME, background jobs, IP allocation |
| — | [vectors/suite](vectors/suite/) | Independent sx1 implementation: hash, KDF, KEM combiner known answer, hybrid signature verification (positive and negative), a signed network map and the coordinator fingerprint; checked against upstream |
| — | [vectors/keyx](vectors/keyx/) | Independent keyx implementation: a fully deterministic exchange in both forms (Init/Resp and the tagged Init2/Resp2; all intermediate values, full messages, InitAuth, SQ frames at both cuts), checked against upstream `core/keyx` both ways and against a live `client/pq` responder (timestamp rules of v0.5.17 included) and initiator |
| — | [vectors/relayproto](vectors/relayproto/) | Independent builder for every `relayproto` v2 frame (incl. BindCheck, BindAck, Punch2 and PunchCall), the punch key, the call keys and tags, checked against upstream |
| — | [vectors/release](vectors/release/) | The signed v0.5.17 manifest and its two signatures (`10`) |

**Vectors.** Each was run for this contract against a checkout of tag `v0.5.17` (on windows/amd64).

- `suite`, `keyx`, `relayproto`: each is a Go program, standard library only apart from the
  upstream packages it cross-checks; `go run .` in the directory, with `go.mod`'s `replace`
  pointing at an upstream checkout, prints its `expected-output.txt` byte for byte (the keyx
  run binds UDP ports on 127.0.0.1; relayproto ends with `ALL CROSS-CHECKS PASSED`).
  - `suite` is that of v0.6.0-next byte for byte: `core/crypto` is identical at `fded081` and
    at the tag.
  - `keyx` changes two lines of v0.5.16's for the timestamp rules of 06 §7.5 (the unanswered
    stale InitAuth is now 2 hours old, and one new line: an InitAuth 3 minutes ahead is answered
    once an exchange was taken); against v0.6.0-next it keeps the other 70 lines and adds 64 for
    the tagged form
    (06 §3.5, §4.3): the same exchange as Init2/Resp2 with the response tag, the refusal of a
    flipped tag, and a live `client/pq` pair with and without the capability.
  - `relayproto` is that of v0.5.16 byte for byte; it keeps the 58 lines of v0.6.0-next and adds 15 for PunchCall
    (07 §3.15): both call keys, three calls, and the first call as the payload of a Data and
    of a Deliver frame. Its `aead.go` is its own ChaCha20-Poly1305 (RFC 8439), so the sealed
    bytes do not come from the library upstream uses.
- `release`: the v0.5.17 manifest (538 bytes) and signatures, byte for byte as the live
  coordinator served them (10 §3). Checked with `release.Verify` and the compiled-in keys of the
  tag: the bundle verifies, and each of the 31,288 single-bit flips of the manifest or either
  signature is rejected (4,304 in the manifest, 512 in the Ed25519 signature, 26,472 in the
  ML-DSA signature). The release keys have not changed, so the v0.5.16 manifest in
  [`../v0.5.16/vectors/release/`](../v0.5.16/vectors/release/) still verifies under them.

There is no vector for the gate assertion (11 §5.2): its bytes are given in the chapter, and
the signature is plain Ed25519 over context ‖ payload. The list of top-level domain names that
new node names are checked against (00 §5.7) is not reproduced either; it is upstream's
`core/validate/tlds.txt`.

## 3. What to read to build one component

All: **00, 01, 06 §2** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps); 05 §12 (exit nodes, optional) |
| **Coordinator** (`master`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (which peers get an exchange) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |
| **Gate** (`midway`) | 11, 03 (as a node), 12 §12.2 (gate socket) | 01 §8 (route key) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real upstream behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`, `docs/deploy-next.md`) differ from what the code
does; this contract follows the code. Upstream did not change `docs/` between v0.5.16 and v0.5.17; the "Docs vs code" sections are
those of the v0.5.16 contract.

## 4. Changes since v0.5.16

Upstream `v0.5.16..v0.5.17` is six commits, no merges. Outside `docs/` (which did not change) they
touch 31 files, 15 of them `_test.go`, and add `core/wireguard/clock*.go` (4 files). "Where" names
the chapter section that specifies the change. Rows marked † are security-relevant (§4.2).

### 4.1 The changes

| Commit | Component | Change | Where |
|---|---|---|---|
| `766e6c3` | Coordinator † | **A node keeps a reserved name it holds.** A node's row is validated for the form of its name only (`validate.LabelSyntax`); reserved names are refused where a node takes a name (enrollment, rename, the store's check of a new node name). At v0.5.16 every write to a node named `midway` — its certificate renewal included — was refused with 403 `node name "midway" is reserved`: the reference deployment's gate node, named `midway` before the label was reserved, could not renew, and the gate failed closed on every route when its configuration lease ran out (2026-12-16). Tranche, group and route rows still check the list on every write | 00 §5.2; 13 §13.2.1; 03 §7; 11 |
| `e70ab4e` | Client, coordinator | **A build after a release counts as that release.** New `release.Since(v, since)`: `Order(v, since) ≥ 0` without error. The client's `peerSince` (Punch2 and 1200-byte fragments by version; punch calls) and the coordinator's `versionSince` (`punch2`/`pq-large-fragments` caps) use it, so `vX.Y.Z-N-g<hash>` and `-dirty` builds get the forms and the calls of their release; before, they got the old forms and no calls. `dev` and other unordered strings still count as old. The update decision (`Order`) is unchanged | 00 §9.2; 10 §3.1; 04 §5.5, §12.2, §12.10; 03 §9; 07 §10.1, §10.2; 05 §4.2 |
| `e0ec061` | Client | **Punch rounds start over when the peer or the relay does.** A punch call after more than 6 min (`roundsGap`: the longest wait + 1 min) of silence, and a move of a relayed peer to another relay (at most once per 6 min), put the rounds back at their first wait. A round that sent nothing (no candidates, call owed) no longer lengthens the next wait; the owed call counts as the round when it goes. Leaving relay mode clears the backoff of the direct copies too | 07 §10.1, §11.8 |
| `c504b7e` | Client † | **Key ages count sleep, not clock steps.** `wireguard.Elapsed` takes the wall clock's age only as far as the sleep a boot clock saw explains it (`CLOCK_BOOTTIME − CLOCK_MONOTONIC` on Linux; the wall clock less `kern.boottime` less monotonic time on macOS; other systems: the wall clock as before). A wall clock stepped forward (by hand, or by unauthenticated NTP) aged every PSK and session at once and failed the node closed with every peer within a minute. Applies to PSK ages and timers, WireGuard sessions and the map's lease | 06 §7.1; 05 §1 item 14, §8.1; 03 §6.3; 04 §12.6 |
| `c504b7e` | Client † | **InitAuth timestamps.** The ±2 min window no longer refuses by itself: the first InitAuth taken from a peer in a run must be within ±1 h (`firstContactSkew`), and after that any newer one is taken, so a pair whose clocks drift apart keep renewing. When the replay floor is more than 2 min ahead of the responder's clock and an unskewed InitAuth no newer than it arrives, the floor is dropped (kept as `wrongTS`, below which skewed Inits stay replays), so a peer whose clock was ahead and is put right can renew again. The clock warning needs two skewed Inits in a row from an address the peer is known at | 06 §7.1, §7.5 |
| `50506cb` | Client | **Sends to an address several peers share count per peer.** Where two peers' endpoints are the same address (two nodes behind one NAT), a socket send there counts for a peer only if it is a handshake initiation whose `mac1` is right for that peer's key; before, one peer's handshakes counted against another and moved it off a working direct path | 07 §11.7 |
| `3819414` | Client † | **A relay is kept for what the datapath authenticates.** The rounds that pass a silent relay over (3 × 15 s) start over only on a handshake, a received message or growing counters from the peer, or on the relay's own NotRegistered/Denied about it — no longer on any Deliver, so a relay that drops a peer's frames can't keep itself chosen by delivering junk "from" it | 07 §11.4 |

Not changed since v0.5.16: every wire format, frame, message, endpoint, field and capability
name (01–04, 06 §3–§6, 07 §3, 08, 09, 11), the sx1 suite and keyx (`core/crypto`, `core/keyx`),
the relay (`relay/`) and gate (`midway/`) code, the CLIs, sockets and state files (12), the
release format, keys and endpoints (10), and `docs/`.

### 4.2 Security-relevant changes

**Client** (including clients built elsewhere from this contract)

1. MUST count sleep in the age of every key and lease (as before), and SHOULD NOT let a wall
   clock set forward age them beyond what the system's sleep explains, where the system has a
   clock that counts sleep and can't be set (06 §7.1). A node whose wall clock can be moved by
   an attacker (unauthenticated NTP) otherwise fails closed with every peer on demand.
2. MUST still refuse an InitAuth that is not newer than the last one taken from that peer, except
   in the one case of 06 §7.5 (a floor left by a clock that was ahead, for an unskewed InitAuth),
   and MUST refuse the first InitAuth of a run more than 1 h from its clock. Taking skewed Inits
   later in a run gives a replay nothing: no PSK is installed without the Conf (06 §7.5).
3. SHOULD count only what the datapath authenticated, or the relay's own answer, as a sign that a
   relay delivers a peer (07 §11.4).
4. MUST NOT report a build version placed at or after `v0.5.16` (for example `v0.5.16-3-g…`)
   unless it acts on punch calls as 07 §10.2 says: v0.5.17 peers now send it calls (00 §9.2).

**Coordinator**

5. MUST let a node keep a name it holds through every change of its row, certificate renewal
   included, and MUST refuse reserved names wherever a node takes a name (00 §5.2).

### 4.3 Mixed deployments (v0.5.16 and v0.5.17)

Same network, same keys, same wire: any mix of v0.5.16 and v0.5.17 components works. What differs:

- **Coordinator.** A v0.5.16 coordinator refuses every write to a node named `midway` (00 §5.2);
  upgrade the coordinator before a gate node of that name next renews. A v0.5.17 coordinator gives
  `punch2` and `pq-large-fragments` to peers on build versions as well; under the live
  deployment's `-withhold-from-old-clients` every peer had them already.
- **Key exchange between clocks more than 2 min apart.** A v0.5.17 responder takes such a peer's
  InitAuth once an exchange has succeeded in the run (and the first within 1 h); a v0.5.16 responder
  refuses it. In a pair of one of each with clocks that far apart, the exchanges the v0.5.17 node
  answers succeed and those the v0.5.16 node answers fail, so the PSK is renewed only by the
  rotation the v0.5.16 node starts (06 §7.3, which side starts first) — or by neither — and the
  pair may fail closed as at v0.5.16.
- **Punch calls to builds.** A v0.5.17 client calls a peer reporting `v0.5.16-N-g…` or later
  builds; a v0.5.16 client does not. Upstream builds of either version handle calls, so this
  only adds calls (07 §10.2).
- **Updates.** `v0.5.17` orders above every earlier build of this network, `v0.5.16-N-g…` included,
  so `subspace update` installs it and keeps state and enrollment (10 §6.3).

### 4.4 What an implementation built from the v0.5.16 contract must change

| Component | Requirement | Where |
|---|---|---|
| Client | Nothing is required for interoperation. SHOULD adopt the key-age rule, the InitAuth timestamp rules, and the path-selection fixes | 06 §7.1, §7.5; 07 §10.1, §11.4, §11.7 |
| Client | If it reports a build version (`vX.Y.Z-N-g…`) after `v0.5.16`: MUST act on punch calls, since v0.5.17 peers call it | 00 §9.2; 07 §10.2 |
| Coordinator | MUST NOT refuse a write to a node's row because the name it already holds is reserved; SHOULD place build versions at their release for the peer caps | 00 §5.2; 03 §9 |
| Relay, gate | Nothing | — |

### 4.5 Corrections to the v0.5.16 text

| # | What the v0.5.16 text said | Now | Where |
|---|---|---|---|
| 1 | 10 §7.2 and README §1 give hashes "rebuilt for this contract" without saying how a Windows checkout differs | On Windows `git archive` converts line endings under `core.autocrlf=true`, and the binaries then differ from the manifest; archive with conversion off | 10 §7.2 |

## 5. Interop hazards worth knowing first

Items 1–14 of the v0.5.16 README (§5 there) still hold, except item 2 (a node named `midway`;
item 1 below) and item 6 (versions; item 2 below). New or changed in v0.5.17:

1. **A node named `midway` renews again** (replaces item 2 of v0.5.16): only a v0.5.17 coordinator
   lets it. Under a v0.5.16 coordinator its renewal is refused with 403, its certificate expires,
   and a gate on that node fails closed when its configuration lease runs out. A node can't be
   *given* the name `midway`, by enrollment or rename, under either (00 §5.2).
2. **A build after a release is that release** (replaces item 6 of v0.5.16) to every version gate
   of v0.5.17 — peers' Punch2 and fragment forms, punch calls, the coordinator's peer caps — but
   not to the update decision, and not to v0.5.16 peers (00 §9.2; 10 §3.1).
3. **Clocks.** Key ages no longer follow a wall clock set forward on Linux and macOS (06 §7.1);
   on other systems upstream still takes the wall clock as it is. Two peers whose clocks are more
   than 2 min apart now keep renewing once they have agreed once in a run, but still cannot
   punch (07 §10.1) and still get the warning in the log (06 §7.5).
4. **Junk from a relay no longer keeps it chosen**, and **one NAT's shared address no longer moves
   a peer off a working path**: path selection reacts to authenticated traffic only (07 §11.4,
   §11.7). A third-party relay that answers nothing about a peer and delivers nothing the datapath
   accepts is passed over after 45 s of sends.
5. **No Windows build is published.** The v0.5.17 manifest holds darwin/arm64, linux/amd64 and
   linux/arm64; a Windows client is offered v0.5.17 by `update --check` and cannot install it
   through `update` (10 §4.3, §6.3).

## 6. Scope limits

- v0.5.14 and earlier (the old network) are not specified here; see the v0.6.0-next README
  §4.3 for what fails against them, and [`../v0.5.12/`](../v0.5.12/) and earlier for their own
  contracts.
- `midway` itself is described only as far as client and coordinator must serve it, plus its
  request handling where it affects them (11).
- The web UI's HTML/CSS and the styled terminal output are informative; the web routes,
  cookies and WebAuthn ceremonies are normative (02 §8).
- Only the release endpoint of the live network was contacted for this contract (through an
  enrolled node's daemon); no mixed pair of versions was run. Statements about mixed pairs
  (§4.3) follow from the releases' code and upstream's tests.
- The vectors were run against the upstream packages at the tag on windows/amd64 only.
- Example addresses in maps, filter vectors and SSH examples are private ranges taken from
  upstream tests (`10.96.0.0/12` and its subnets) or documentation ranges; they do not
  describe any deployment.
- Citations were carried from `v0.5.16` to `v0.5.17` by git's diff hunks (`git diff -U0`); the
  37 whose lines a hunk touched were read again, the sections this release rewrote were cited
  afresh, and the others stay as carried. Citations in sections this release did not touch were
  not read again.
