<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.21 — interface contract

This directory specifies every externally observable interface of subspace as of upstream tag
**`v0.5.21`** (commit `70205de` on branch `main`): wire formats, HTTP APIs, cryptographic
protocols, certificate profiles, timers, local interfaces and the behavior each component must
exhibit so that an independently built client, coordinator (`master`), relay or gate (`midway`)
interoperates with the real v0.5.21 implementations of the others.

v0.5.21 is the seventh release of the redesigned network (tags `v0.5.15` … `v0.5.21`). It is 8
commits after v0.5.20, whose contract, [`../v0.5.20/`](../v0.5.20/README.md), lists what changed
before. **No message, frame, field, header or capability changed.** What changed is what the sides
do with them: nodes date the messages they send each other by the coordinator's clock (03 §5.10), and
several checks and limits are stricter (§4.2 below). Every mix of components of v0.5.16 to v0.5.21
works (§4.3).

This directory is complete by itself: nothing in it has to be looked up in the v0.5.20 contract, except
the history.

**Version names.** As in the earlier contracts: "v0.5.14 and earlier" (or "the old network")
means the design that tags up to `v0.5.14` carry; there is **no compatibility** with it in either
direction. The contract named v0.6.0-next is older than v0.5.16 despite its number. Text that names
one of the releases v0.5.16 to v0.5.20 as the one that brought something in, with nothing said of a later change,
describes v0.5.21 as well; so do sentences about mixed pairs that say "v0.5.19" for the newer side.

## 1. Release identity

| Item | Value |
|---|---|
| Contract name | `v0.5.21` |
| Upstream commit | `70205de` (`70205dea2b4907bcb69e67b51cf26d57a5cad378`), tag `v0.5.21` (an **annotated** tag, 2026-12-23T02:13:45Z), on branch `main` |
| Ancestry | `6e1fb4a` (tag `v0.5.20`) → 8 commits, no merge → `70205de` (tag `v0.5.21`): `19eda23`, `7e84dd3`, `d05ae3f`, `9ea5a01`, `c12d9c9`, `8c38606` (#45), `6bf0ef7` (#46), `70205de` (#47). The first five are CI, tests and documents |
| Version string | **`v0.5.21`**, a release `vX.Y.Z` (see `00` §9.2, `10` §3.1). Builds of other commits made by `scripts/deploy-next.sh` link `git describe --tags --always --dirty` into `core.Version` (`v0.5.21-N-g<hash>`, `-dirty` if built from a modified tree; before the tag was made the same commits described themselves as `v0.5.20-N-g<hash>`); the version gates place such a build at its release |
| Toolchain | **Go 1.27.5**, as for v0.5.18 to v0.5.20, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.21"`; everything is built twice and the two builds must be the same (10 §7.1) |
| Build image | That of v0.5.19, unchanged: `deploy/build/Dockerfile` on `busybox:1.36.1-musl` pinned by digest, with the go.dev Go 1.27.5 archive checked by hash (10 §7.1; the hashes are in the [v0.5.19 README](../v0.5.19/README.md#1-release-identity)). The bytes of a binary don't depend on it |
| Signed release | **yes**: manifest `version` `v0.5.21`, `sequence` 1797993634, created `2026-12-23T02:40:34Z`, expires `2027-06-21T02:40:34Z`, `commit` `70205dea2b4907bcb69e67b51cf26d57a5cad378` and `go` `go1.27.5`, with `subspace` for darwin/arm64, linux/amd64 and linux/arm64 (`10` §1.2, §7.2; [`vectors/release/`](vectors/release/)). `master`, `relay` and `midway` are not in the manifest, and there is **no Windows build** in it |

Reference hashes. The nine binaries were rebuilt for this contract from `git archive` of the commit,
outside a repository (`-buildvcs=false`), natively, with the flags above and the go.dev Go 1.27.5 on
darwin/arm64 (the Linux targets cross-compiled). All nine **equal** the `SHA256SUMS` of the
publisher's own build, which was made in the container, and the three `subspace` hashes **equal**
those of the signed manifest. The live network was not queried.

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `eb32899bba193e52889d608585819b73414f8d8e407b4766061e85a17be8bd3e` |
| `subspace` | linux/amd64 | `715502a776b6d9afbe146efef1d8a4364097f7661096dc28f711a57f99bcd35f` |
| `subspace` | linux/arm64 | `d398f32b3c6b8354b369a9aa9e077f8ce96ca7e102af9c7e4c1d428c95c27aaa` |
| `master` | linux/amd64 | `792b0226401fb9d40e790309fc4e7679487bbab93135e847107538b1395d15de` |
| `master` | linux/arm64 | `1b212cc206f7354227d48384ff7888f6c9494697c4b321ff06cadb16db21fb03` |
| `relay` | linux/amd64 | `5ae3688adbd70043209493dd6b7fa673bbeaba4c15fa44f1a9b1ff4088e6ed7c` |
| `relay` | linux/arm64 | `8af440aa1af3716a52484b28e93e6104b531a85ff01597e2d723301467d08012` |
| `midway` | linux/amd64 | `7c02153d51465c3b1dafce4ef28386a6b42f67324376fc70f940e1b10655e2ed` |
| `midway` | linux/arm64 | `0f92ddb7c137ff6fa853c905f16f03dbddc36d9abde4407e8ecc5fd66013d4fc` |

## 2. Documents

| # | Document | Contents |
|---|---|---|
| 00 | [Overview](00-overview.md) | Architecture, trust model, key inventory, naming and reserved names (with where to get the list of top-level domains, §5.7), identifiers, wire encoding conventions, HTTP conventions, capabilities, peer caps and version gates (§9.2), the five optional things of v0.5.19 in one table, and what a client without them owes (§9.4) |
| 01 | [PKI](01-pki.md) | CA hierarchy, certificate profiles, every TLS connection and its SNI, coordinator fingerprint over the sx1 identity key, revocation, non-X.509 keys and their signing contexts, key sealing |
| 02 | [Enrollment and web](02-enrollment-and-web.md) | Device-code enrollment, WebAuthn relying party, bound ceremonies and what an approver is asked again at the commit (§6.11), sessions, registration links, rate limits (incl. the one on names, §7.6 (e)), full web HTTP surface |
| 03 | [Node API](03-node-api.md) | Every node-facing `/api/v1` endpoint, connection pools, SNI, rate limits, sync long-poll and capabilities, a map as changes (§5.8), compressed answers (§5.9), **the mesh's time (§5.10, new)**, renewal, service certificates, client sync loop |
| 04 | [Network map and policy](04-netmap-and-policy.md) | How the master builds each node's map (roles, exit nodes, `caps`, names a record's short name holds, which reported endpoints are passed on); the map signature and how a client accepts a map, the keys pinned by node id, and what a full store of them forgets (§10.2); mesh ranges, peers, packet filter, mesh DNS |
| 05 | [Datapath](05-datapath.md) | WireGuard conformance, how initiations are dated (§2.5), handshake budgets, interface, ports, several datagrams at a time (§4.3), peers, roaming, PSK installation, kernel vs userspace, guards (§9.1: before the host's own NAT), unreachable routes, sleep and network changes, exit nodes and their limits (§12) |
| 06 | [Crypto suite and keyx](06-suite-and-keyx.md) | The sx1 suite; the keyx PSK exchange (types `0x11`–`0x14`, InitAuth, "SQ" framing in the clear and sealed (§6.4), engine timers and budgets, sealed exchanges (§7.11), WireGuard's path (§7.12), all of it together (§7.13)); test vectors |
| 07 | [Relay protocol](07-relay-protocol.md) | `relayproto` v2 frames and MACs, the compact Deliver (§3.16), bindings, punch probes, node↔relay TLS and UDP, tickets, caps, one Status per burst (§7), client path selection |
| 08 | [Relay ↔ coordinator](08-relay-coordinator.md) | Relay tranche and enrollment, `/api/v1/relay/sync`, ticket key and rotation, ticket bundles, denylist, relay state and CLI |
| 09 | [SSH](09-ssh.md) | SSH CAs, certificate profiles, forwarding policy, superadmin access, touch approval, managed and system sshd, `subspace ssh` |
| 10 | [Release and update](10-release-and-update.md) | Signed manifest, release keys (unchanged), version ordering, freshness, update endpoints and flow, release deltas (§4.4, §5.4), the build in a container, what the publisher checks in a manifest (§7.3) |
| 11 | [midway](11-midway.md) | Gate config and long-poll, gate-only socket, assertions, `/midway/authorize`, the daemon `gate` call, midway's request handling and its limits (§7.2), coordinator ↔ gate compatibility |
| 12 | [Local interfaces](12-local-interfaces.md) | CLIs of `subspace`, `master`, `relay` and `midway`, daemon control socket, `Status` (with `pq_path`, §12.2.5), what a terminal shows and a pipe doesn't (§12.1.5, §12.1.18), state files, service units, environment variables |
| 13 | [Coordinator internals](13-coordinator-internals.md) | Data model, store and journal, `master init`, admin commands (incl. `policy set -moved`), KEK, TLS and ACME, background jobs, IP allocation |
| — | [vectors/suite](vectors/suite/) | Independent sx1 implementation: hash, KDF, KEM combiner known answer, hybrid signature verification (positive and negative), a signed network map and the coordinator fingerprint; checked against upstream (06 §9.1) |
| — | [vectors/keyx](vectors/keyx/) | Independent keyx implementation: a fully deterministic exchange in both forms, all intermediate values, InitAuth, the frames in the clear at both cuts; checked against upstream both ways and against a live responder and initiator (06 §9.2) |
| — | [vectors/sealed](vectors/sealed/) | Sealed key-exchange frames (06 §6.4): the keys of a pair, a long message in both cuts and a short one, frame by frame, 15 frames that must be refused, each with its reason; live checks as responder, as initiator, and on WireGuard's path with each frame carried in a compact Deliver (06 §9.3) |
| — | [vectors/relayproto](vectors/relayproto/) | Independent builder for every `relayproto` v2 frame with the magic, the punch key, the call keys and tags, checked against upstream (07 §16) |
| — | [vectors/compact](vectors/compact/) | Compact Delivers (07 §3.16) over UDP and on the stream, 13 of them with a full round trip, one that is longer than it needs to be, the rule for the 24-bit counter, 16 frames that must be refused (07 §16) |
| — | [vectors/mapdelta](vectors/mapdelta/) | Two small maps, their hashes, the change between them written by hand step by step and as upstream makes it, padding, a real sx1 signature, 17 bodies that must be refused, and `map_hash` in a sync request with the report's hash beside it (03 §5.8) |
| — | [vectors/reldelta](vectors/reldelta/) | A `SSDELTA1` delta written by hand with every kind of step, one made by upstream, 17 that must be refused, and a well-formed one that makes another file (10 §4.4) |
| — | [vectors/pins](vectors/pins/) | The key pin of a peer (04 §10.2), the rule that leaves a peer out and what a full store forgets; the JSON of `pins`, `key_changes`, `call_mapped_only`; and, each in a part of its own that a client without the feature skips, `exit_node_id` (exit nodes) and `commit`, `go` and the freshness rule of a manifest (updates) |
| — | [vectors/release](vectors/release/) | The signed v0.5.21 manifest and its two signatures (`10`) |

**Vectors: how to use them.** `expected-output.txt` in each directory is the vector: inputs,
intermediate values and results in hex, readable with this contract alone. The Go program beside
it is what printed it. It is standard library only apart from the upstream packages it checks
itself against, so it **can't be run without an upstream checkout** (`go run .` with `go.mod`'s
`replace` pointing at one, Go 1.27.5): a reader who has only this contract compares with the text
file, and may read the program as one more statement of the rules. In the sections of a file headed
"against …", and in the line `ALL CROSS-CHECKS PASSED`, the program reports checks it made
against upstream's code; there is nothing in them to reproduce.

Each was run for this contract against an export of the commit (`git archive`, outside the
upstream checkout) on darwin/arm64, and prints its `expected-output.txt` byte for byte (keyx
and sealed bind UDP ports on 127.0.0.1).

- **`suite`, `keyx`, `sealed`, `relayproto`, `compact`, `mapdelta` and `reldelta` did not change**: run against
  v0.5.21 each prints the v0.5.20 file byte for byte (50, 136, 105, 73, 161, 64 and 56 lines). The generators differ
  from v0.5.20's in comments only. (The report in `mapdelta` goes on naming `v0.5.19` as its `client_version`: it
  is an example, and its hashes stay comparable.)
- **`pins`**: the same cases, with the values of this release (version, commit, times).
- `release`: **changed**, as with every release: the v0.5.21 manifest (606 bytes) and its two
  signatures, byte for byte as `scripts/publish.sh v0.5.21` signed them (10 §3). Checked with
  `release.Verify` and the compiled-in keys of the tag: the bundle verifies, the three binaries it
  names have its hashes and sizes, and each of the 31,832 single-bit flips of the manifest or either
  signature is rejected. The release keys have not changed: the manifests of v0.5.16 to v0.5.20 in the
  earlier contracts still verify under them. A node that was offered the v0.5.21 manifest refuses the five older
  ones as older (10 §3.2).

The rules on time (03 §5.10, 05 §2.5, 06 §7.5, 07 §10.1) have no vector: they are about clocks, not bytes.
There is no vector for the gate assertion (11 §5.2): its bytes are given in the chapter, and
the signature is plain Ed25519 over context ‖ payload. The list of top-level domain names that
new node names are checked against is not reproduced either, because its licence isn't upstream's to
pass on; 00 §5.7 says which published version it is, where that comes from, how many names it has and
the SHA-256 of the list in a form anybody can make from it.

## 3. What to read to build one component

All: **00, 01, 06 §2** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03 (§5.8: maps as changes, optional; **§5.10: the mesh's time**), 04 §3–§14 (§10.2: key pins), 05 (§2.5: dates of initiations; §9.1: the guard), 06 (§6.4, §7.11, §7.12: optional), 07 (node side; §3.16: optional), 09 §4–6, 10 §1–4 & §6 (§4.4: optional), 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps); 05 §12 (exit nodes, optional) |
| **Coordinator** (`master`) | 02, 03 (§5.10: the `Date` header), 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (which peers get an exchange) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |
| **Gate** (`midway`) | 11, 03 (as a node), 12 §12.2 (gate socket) | 01 §8 (route key) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real upstream behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`, `docs/deploy-next.md`) differ from what the code
does; this contract follows the code.

**A client built from the v0.5.20 contract** finds what it has to look at in §4.4.
A client author who wants to know what may be left out reads 00 §9.4.

## 4. Changes since v0.5.20

### 4.1 The changes

| Commit | Component | Change | Where |
|---|---|---|---|
| `70205de` | Client † | **The mesh's time.** InitAuths, WireGuard initiations (userspace datapath), Punch2s and punch calls are dated, and the peers' checked, by the coordinator's clock, which the client reads from the `Date` header of its answers. When it isn't sure of the time it sends `HEAD /healthz`. The time is kept over a stop and start of the daemon (not over the one that ends an update), in the state file `meshtime` | 03 §5.10; 05 §2.5; 06 §3.4; 07 §10.1, §10.2; 12 §12.5.1 |
| `70205de`, `8c38606` | Client † | Times that go into messages never wrap around, and only grow, except that InitAuth and punch times go back to the right one when the last sent is more than 2 min 10 s ahead. What a receiver remembers from a clock that was far ahead stops counting once the clock is put right: for a peer's Inits when the last is more than 2 min 5 s ahead (it was 2 min), for punch times by starting the window over (more than 125 s ahead), for WireGuard's initiations by a count kept apart. A `ts` of 2^63 or more is refused | 05 §2.5; 06 §3.4, §7.5; 07 §3.12, §3.14, §3.15, §10.1, §10.2 |
| `8c38606` | Client † | The key exchange: a Conf or an Ack that comes 10 s late or later, sleep counted, installs nothing; an Init dated now doesn't wait for the second that one of another time used up; sealed messages in assembly are counted per source and sender | 06 §6.4, §7.4, §7.5 |
| `8c38606` | Client † | WireGuard: an initiation that isn't answered in time is forgotten, and only the one in flight makes a session | 05 §2.4 |
| `6bf0ef7` | Client (exit node) † | Each exit client may have 4096 connections open, or a quarter of the host's connection table if that is less | 05 §12.3; 04 §13.4 |
| `8c38606` | Client (exit node) † | No packet of an exit client leaves from a port the node itself uses | 05 §12.3; 04 §13.4 |
| `8c38606` | Coordinator, relay, gate † | A peer may present at most four certificates, and only those with ECDSA P-256 keys count as intermediates | 01 §5.1; 03 §2.2; 07 §5.1; 11 §3 |
| `8c38606` | Relay | First contact with the coordinator over TLS 1.3 only | 01 §5.1; 08 §2.1 |
| `8c38606` | Relay † | What a relay remembers of the newest bundle of a node is forgotten with the ticket key that signed it | 07 §5.3; 08 §5 |
| `8c38606` | Coordinator † | A new ticket key is always dated later than those before it, and a rotation without overlap stores no `not_before` | 01 §8.2; 08 §5; 13 §13.2.13 |
| `8c38606`, `6bf0ef7` | Coordinator † | Registering a security key: at most eight certificates in a packed attestation statement; an intermediate with an RSA key over 8192 bits is left out | 02 §6.5 |
| `8c38606` | Coordinator † | SSH certificates are signed only for principals that are one plain name | 09 §3.3 |
| `8c38606` | Client † | The answer with a node's host certificate is checked in full before any sshd reads it | 09 §5.4 to §5.6 |
| `8c38606` | Client † | `subspace ssh` takes a target's host key only from the tranche's CA (needs OpenSSH 8.5), keeps the login's key out of the agent and deletes it also when a signal ends the login | 09 §6; 12 §12.1.9 |
| `8c38606` | Client, publisher † | A manifest with only one of `expires` and `sequence` is malformed | 10 §3 |
| `8c38606` | Client † | The installed copy of a release is checked as it is written; each download has a file of its own; a record of offered releases that can't be read or written is reported | 10 §6.1, §6.2 |
| `8c38606`, `6bf0ef7` | Coordinator, gate | ACME: the directory URL must be `https`, except on a loopback address; a certificate that lacks a name asked for is refused and the one held stays; one that is due for renewal as soon as it is issued is served, and the next is asked for after a minute, doubling to an hour | 13 §13.8; 11 §7 |
| `70205de` | Coordinator | Commands that take a number of days take at most 36500 | 13 §13.6.5; 12 §12.3 |
| `8c38606` | `core/crypto`, `core/keyx` † | An SLH-DSA signature is computed twice and compared before it is given out; more secrets are overwritten after use. The bytes made are the same | 06 §2.6 |
| `19eda23`, `7e84dd3`, `d05ae3f`, `9ea5a01`, `c12d9c9` | CI, tests, documents | The vectors of the contract are run against every change; two tests; how to contribute | — |

† security-relevant.

### 4.2 Security-relevant changes

Everything marked † above. What each asks of an implementation built elsewhere is in §4.4.

### 4.3 Mixed deployments (v0.5.16 to v0.5.21)

**Every pair works, in either direction**, with the formats that the older side knows: what v0.5.21 does beside
v0.5.16, v0.5.17 or v0.5.18 is what v0.5.19 does, in the chapters (00 §9.3, §9.4; 03 §5.1.3; 06 §7.11,
§7.12, §10; 07 §13; 08 §10; 10 §6.3; 11 §9.4) and in one table in the [v0.5.19 README](../v0.5.19/README.md), §4.3 there.

- **Two clocks in one pair.** A node of v0.5.20 or earlier dates its messages by its system's clock, one of v0.5.21
  by the coordinator's. That makes no difference while the older node's clock is right. If it is more than 2 minutes
  from the coordinator's, the pair finds no direct path by punching, and more than an hour, the newer node, after a
  start, takes no Init of the older one (03 §5.10). Before, the same was so of the two system clocks.
- **Certificates.** Every upstream component presents two, so the limit of four refuses none of any version.
- **What `v0.5.21` as `client_version` changes: nothing beyond `v0.5.19`** (00 §9.2).
- **Going back** to v0.5.20 needs nothing: state file, store, backup and release directory have the same form, and
  the file `meshtime` is not looked at by earlier versions (12 §12.5, 13 §13.5).
- **Updates.** `v0.5.21` orders above `v0.5.20` and its later builds (`v0.5.20-N-g…`), so `subspace update` installs
  it and keeps state and enrollment. The update that brings v0.5.21 is still carried out by the updater of the version
  before (10 §6.2).

### 4.4 What an implementation built from the v0.5.20 contract must change

**Client.** To keep exchanging traffic with v0.5.21 components: **nothing**, if its clock is right and it presents the
`cert_chain` it was given.

| # | Requirement | Level | Where |
|---|---|---|---|
| 1 | Refuse a `ts` of 2^63 or more, and compare times, those of InitAuths, Punch2s and punch calls, so that they can't wrap around | MUST | 06 §7.5, §8 item 31; 07 §10.1, §10.2 |
| 2 | Install no PSK on a Conf that comes 10 s or more after the Init was answered, nor on an Ack 10 s or more after the first Conf. Count the time asleep, and check when the message arrives | MUST | 06 §8 item 30 |
| 3 | Present at most four certificates, its own first | MUST | 01 §5.1 |
| 4 | Check the answer with the host certificate, CA included, for every sshd it hands them to | MUST | 09 §5.6 |
| 5 | Know the target of an SSH login by the tranche's host CA alone | MUST | 09 §6.2 |
| 6 | If it updates itself: refuse a manifest with only one of `expires` and `sequence`, and compare the file being installed with the manifest before it takes the old one's place | MUST | 10 §3, §6.2 |
| 7 | Take no time from an answer that the pinned root doesn't authenticate | MUST (if it does 8) | 03 §5.10 |
| 8 | **Date messages to peers, and check theirs, by the coordinator's clock.** Seven steps are enough. Whichever clock is used, it is the same one for all four uses of punch times (MUST, 07 §10.1) | SHOULD | 03 §5.10 |
| 9 | Start the window of a peer's punch times over when it is more than 125 s ahead of one's own time | SHOULD | 07 §3.12, §10.1, §10.2 |
| 10 | With a WireGuard of its own: timestamps that only grow, those far ahead counted apart, unanswered initiations forgotten | SHOULD | 05 §2.4, §2.5 |
| 11 | Let an Init dated now not wait for one of another time; count sealed messages in assembly per source and sender | SHOULD | 06 §8 items 29, 32 |
| 12 | As an exit node: limit each client's connections, and keep the node's own ports out of the translation | SHOULD | 05 §12.3 |
| 13 | Use a new key for each SSH login, outside any agent, and delete it also when a signal ends the login; say when the record of offered releases can't be kept | SHOULD | 09 §6.2; 10 §3.2 |
| 14 | Report `v0.5.21` as `client_version` once it is what this contract describes, by the rule of 00 §9.2. Nothing depends on it | SHOULD | 00 §9.2 |

**Coordinator.**

| # | Requirement | Level | Where |
|---|---|---|---|
| 1 | A correct `Date` header on every answer of the node API and of `/healthz`, a synchronized clock, and an answer to `HEAD /healthz` without holding it and without a credential | MUST | 03 §5.10 |
| 2 | Sign tickets with the key made last, and after a rotation without overlap never list the key before it again, also when its clock was set back | MUST | 08 §5 |
| 3 | Bound the certificates of an attestation statement | MUST | 02 §6.5 |
| 4 | Sign SSH certificates only for principals that are one plain name | MUST | 09 §3.3 |
| 5 | Refuse chains of more than four certificates before verifying them, and use only P-256 intermediates | SHOULD | 01 §5.1 |
| 6 | Back off when a new certificate is already due for renewal | SHOULD | 13 §13.8 |

**Relay.** MUST verify the client's chain on resumed sessions as on new ones (07 §5.1). SHOULD apply the same two rules to
certificate chains, and forget what it remembers of bundles when their ticket key is retired (07 §5.1, §5.3).

**Gate.** SHOULD apply the two rules to the chain of an `https` target (11 §3).

**Whoever publishes releases** MUST set both `expires` and `sequence` (10 §3.2), as upstream's tool has since v0.5.11.

### 4.5 Corrections to the v0.5.20 text

| # | What the v0.5.20 text said | Now | Where |
|---|---|---|---|
| 1 | The time that has passed on a lease is the larger of the monotonic clock's and the system clock's | The system clock's counts only as far as a clock that runs through sleep bears it out | 03 §11 |
| 2 | An attestation statement with `x5c` and another `alg` is not checked at all | Its certificates must still parse, or the registration fails | 02 §6.5 |
| 3 | That the `ssh` refusal "no node" also covers a target that may only open connections to the caller is new in v0.5.20 | It is v0.5.19's | 09 §8.1 |

## 5. Interop hazards worth knowing first

1. **The coordinator's clock is the network's** (new in v0.5.21). Nodes follow its `Date` header, so a coordinator
   whose clock is wrong takes them with it, and so does one that sends a cached `Date`; one that sends none leaves them
   to their own clocks.
   Certificates, leases and kernel WireGuard go by each host's system clock as before: every host still needs time
   synchronization (03 §5.10).
2. Items 1–13 of the [v0.5.19 README](../v0.5.19/README.md) (§5 there) still hold, with those of the earlier contracts
   that it names. The one most easily overlooked: **listing a capability is a promise with immediate effect** (item 1
   there; 06 §7.11).

## 6. Scope limits

- v0.5.14 and earlier (the old network) are not specified here; see the v0.6.0-next README
  §4.3 for what fails against them, and [`../v0.5.12/`](../v0.5.12/) and earlier for their own
  contracts.
- `midway` itself is described only as far as client and coordinator must serve it, plus its
  request handling where it affects them (11).
- The web UI's HTML/CSS, the styled terminal output and the mascot are informative; the web routes,
  cookies and WebAuthn ceremonies are normative (02 §8).
- The live network was not contacted for this contract: the release vector is the publisher's signed
  release directory, and what a master serves once v0.5.21 is published follows from the code
  (10 §4.3). No mixed pair of versions was run as programs; what §4.3 says of earlier versions beside v0.5.21 follows from the
  difference between the two commits, which was read in full.
- The vectors and the release checks were run against an export of the tag on darwin/arm64 only,
  with Go 1.27.5.
- Example addresses in maps, filter vectors and SSH examples are private ranges taken from
  upstream tests (`10.96.0.0/12` and its subnets) or documentation ranges; they do not
  describe any deployment. The deployment scripts are described only as far as earlier
  contracts did; account, instance and bucket names are not part of this contract.
- **Citations.** The citations of the v0.5.20 contract (3,839 passages) were carried to `v0.5.21` by git's
  diff hunks (`git diff -U0`), and for each the text of the cited lines at the two commits was compared: all but 143
  are byte-identical. Those 143 were read again, and the text or the lines corrected where they had changed. Every range
  cited in the chapters now (3,770 different ones) lies within its file at `70205de`. Citations of lines this
  release did not change were not read again.
