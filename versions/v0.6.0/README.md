<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.6.0 — interface contract

This directory specifies every externally observable interface of subspace as of upstream tag
**`v0.6.0`** (commit `3724ec6` on branch `main`): wire formats, HTTP APIs, cryptographic
protocols, certificate profiles, timers, local interfaces and the behavior each component must
exhibit so that an independently built client, coordinator (`master`), relay or gate (`midway`)
interoperates with the real v0.6.0 implementations of the others.

v0.6.0 is the ninth release of the redesigned network (tags `v0.5.15` … `v0.5.22`, `v0.6.0`). It is 10
commits after v0.5.22, whose contract, [`../v0.5.22/`](../v0.5.22/README.md), lists what changed
before. **No message, frame, field, header or capability changed**, whatever the step in the number suggests. What changed
is how soon a client leaves a relay that fell silent and where a relayed pair starts, what the coordinator and the gate let one
sender hold, how the coordinator stops, and what survives a power cut or a full disk (§4 below). Every mix of
components of v0.5.16 to v0.6.0 works (§4.3).

This directory is complete by itself: nothing in it has to be looked up in the v0.5.22 contract, except
the history.

**Version names.** **v0.6.0 is not v0.6.0-next.** The contract named [v0.6.0-next](../v0.6.0-next/) describes commit
`fded081`, which is older than v0.5.16 despite its number; it was never a release, and v0.6.0 is not its final form but the
successor of v0.5.22. As in the earlier contracts, "v0.5.14 and earlier" (or "the old network")
means the design that tags up to `v0.5.14` carry; there is **no compatibility** with it in either
direction. Text that names
one of the releases v0.5.16 to v0.5.22 as the one that brought something in, with nothing said of a later change,
describes v0.6.0 as well; so do sentences about mixed pairs that say "v0.5.19", "v0.5.21" or "v0.5.22" for the newer side.

## 1. Release identity

| Item | Value |
|---|---|
| Contract name | `v0.6.0` |
| Upstream commit | `3724ec6` (`3724ec6513ab46196726028d9ed13b5080776076`), tag `v0.6.0` (an **annotated**, signed tag, 2026-12-25T14:29:25Z), on branch `main` |
| Ancestry | `3447d07` (tag `v0.5.22`) → 10 commits, no merge → `3724ec6` (tag `v0.6.0`): `3024d1c` (#59), `3c48d8f` (#61), `442a123` (#60), `d470472` (#62), `56ede42` (#63), `b020764` (#64), `77c24a9` (#65), `3fc2e6b` (#66), `bfce46b` (#67), `3724ec6` (#68). The first two are tests |
| Version string | **`v0.6.0`**, a release `vX.Y.Z` (see `00` §9.2, `10` §3.1). It orders above v0.5.22, every later build of that and any v0.5.23. Builds of other commits made by `scripts/deploy-next.sh` link `git describe --tags --always --dirty` into `core.Version` (`v0.6.0-N-g<hash>`, `-dirty` if built from a modified tree; before the tag was made the same commits described themselves as `v0.5.22-N-g<hash>`); the version gates place such a build at its release |
| Toolchain | **Go 1.27.5**, as for v0.5.18 to v0.5.22, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.6.0"` (10 §7.1) |
| Build image | That of v0.5.19, unchanged: `deploy/build/Dockerfile` on `busybox:1.36.1-musl` pinned by digest, with the go.dev Go 1.27.5 archive checked by hash (10 §7.1; the hashes are in the [v0.5.19 README](../v0.5.19/README.md#1-release-identity)). The bytes of a binary don't depend on it |
| Signed release | **None was at hand** when this contract was written, within an hour of the tag: no manifest, sequence, times or publisher's checksums of v0.6.0 are given here. The worked example and the vector are the signed manifest of **v0.5.22**, whose form and keys v0.6.0 has unchanged (`10` §1.2, §7.2; [`vectors/release/`](vectors/release/)) |

Reference hashes. The nine binaries were built for this contract from `git archive` of the commit,
outside a repository (`-buildvcs=false`), natively, with the flags above and Go 1.27.5 on
darwin/arm64 (the Linux targets cross-compiled). They were **not compared with a publisher's build of v0.6.0**, for want
of one. The same commands on the same machine, run on the tree of `v0.5.22`, gave the nine hashes in that release's README, three of which
its signed manifest holds. The live network was not queried.

| Binary | Platform | SHA-256 | Bytes |
|---|---|---|---|
| `subspace` | darwin/arm64 | `dc20762784b5f0accaffc78ab36d4a9c0aa4bf06430ec965f8226b4052ae93ae` | 9,526,642 |
| `subspace` | linux/amd64 | `36d7b2502dd79f172e30c703a4c80052803e4dc5555f7357c106414caf62e7a7` | 10,588,320 |
| `subspace` | linux/arm64 | `440000784ff26ff7c69dc96c05562cfbb40e08748a86c321fb1e1d343d6eb722` | 9,765,024 |
| `master` | linux/amd64 | `ff0b58d0dc654f96819c5b4f056fd389e1ebe6ea813fd54025040fb75776862a` | 13,406,368 |
| `master` | linux/arm64 | `c86fb24e7d29fee01701f57a658b8a5025efe672b6fc5518fdb0704ad88e03c9` | 12,386,464 |
| `relay` | linux/amd64 | `aeefa7cebab0c3960f8e0e5e0e757f2836b16c490ec435c5ba00422ca00d3034` | 8,175,776 |
| `relay` | linux/arm64 | `96bf7439d239ba9c965d432cf859d8a93d34e7f522ebdb3ff9a8b27cc5d11350` | 7,602,336 |
| `midway` | linux/amd64 | `d9ba6ae89310e1ee21912a54a6acdccbf815a10076c59812a57a0aa77bd8e178` | 8,933,536 |
| `midway` | linux/arm64 | `c9ea6179ac05dc3eb181d0b314a294bc7b91f5eedf84ad6eeefada5423bd50e0` | 8,257,696 |

## 2. Documents

| # | Document | Contents |
|---|---|---|
| 00 | [Overview](00-overview.md) | Architecture, trust model, key inventory, naming and reserved names (with where to get the list of top-level domains, §5.7), identifiers, wire encoding conventions, HTTP conventions, capabilities, peer caps and version gates (§9.2), the five optional things of v0.5.19 in one table, and what a client without them owes (§9.4) |
| 01 | [PKI](01-pki.md) | CA hierarchy, certificate profiles, every TLS connection and its SNI, coordinator fingerprint over the sx1 identity key, revocation, how many certificates are on record (§7.2), non-X.509 keys and their signing contexts, key sealing |
| 02 | [Enrollment and web](02-enrollment-and-web.md) | Device-code enrollment, WebAuthn relying party, bound ceremonies and what an approver is asked again at the commit (§6.11), sessions, registration links, rate limits (incl. the one on names, §7.6 (e)), full web HTTP surface |
| 03 | [Node API](03-node-api.md) | Every node-facing `/api/v1` endpoint, connection pools, what one connection may carry and how its requests are counted (§2.1), SNI, rate limits, sync long-poll and capabilities, a map as changes (§5.8), compressed answers (§5.9), the mesh's time (§5.10), renewal, service certificates, the bounds for all nodes of one owner (§8.1), what a stopping coordinator answers (§5.4), client sync loop |
| 04 | [Network map and policy](04-netmap-and-policy.md) | How the master builds each node's map (roles, exit nodes, `caps`, names a record's short name holds, which reported endpoints are passed on); the map signature and how a client accepts a map, the keys pinned by node id, and what a full store of them forgets (§10.2); mesh ranges, peers, packet filter, mesh DNS |
| 05 | [Datapath](05-datapath.md) | WireGuard conformance, how initiations are dated (§2.5), handshake budgets, interface, ports, several datagrams at a time (§4.3), peers, roaming, PSK installation, a kernel peer whose handshakes stop (§7.5), kernel vs userspace, guards (§9.1: before the host's own NAT), unreachable routes, sleep and network changes, exit nodes and their limits (§12) |
| 06 | [Crypto suite and keyx](06-suite-and-keyx.md) | The sx1 suite; the keyx PSK exchange (types `0x11`–`0x14`, InitAuth, "SQ" framing in the clear and sealed (§6.4), engine timers and budgets, sealed exchanges (§7.11), WireGuard's path (§7.12), all of it together (§7.13)); messages dated ahead of the receiver's clock, for the exchange, WireGuard and punches alike (§7.14); which side starts a rotation (§7.3); test vectors |
| 07 | [Relay protocol](07-relay-protocol.md) | `relayproto` v2 frames and MACs, the compact Deliver (§3.16), bindings, punch probes, node↔relay TLS and UDP, tickets, caps, one Status per burst (§7), client path selection, **a relay that falls silent (§6.5, §11.3) and where a relayed pair starts (§11.8)** |
| 08 | [Relay ↔ coordinator](08-relay-coordinator.md) | Relay tranche and enrollment, `/api/v1/relay/sync`, the size of a relay's configuration (§4.7), ticket key and rotation, ticket bundles, denylist, relay state and CLI |
| 09 | [SSH](09-ssh.md) | SSH CAs, certificate profiles, forwarding policy, superadmin access, touch approval, managed and system sshd, `subspace ssh` |
| 10 | [Release and update](10-release-and-update.md) | Signed manifest, release keys (unchanged), version ordering, freshness, update endpoints and flow, release deltas (§4.4, §5.4), the build in a container, what the publisher checks in a manifest (§7.3) |
| 11 | [midway](11-midway.md) | Gate config and long-poll, gate-only socket, assertions, `/midway/authorize`, the daemon `gate` call, midway's request handling and its limits (§7.2), coordinator ↔ gate compatibility |
| 12 | [Local interfaces](12-local-interfaces.md) | CLIs of `subspace`, `master`, `relay` and `midway`, daemon control socket, `Status` (with `pq_path`, §12.2.5), what a terminal shows and a pipe doesn't (§12.1.5, §12.1.18), state files, service units, environment variables |
| 13 | [Coordinator internals](13-coordinator-internals.md) | Data model, store and journal, `master init`, journal budgets and certificates on record (§13.3.6, §13.3.7), admin commands (incl. `policy set -moved`), KEK, TLS and ACME, background jobs, memory and log lines (§13.9), IP allocation |
| — | [vectors/suite](vectors/suite/) | Independent sx1 implementation: hash, KDF, KEM combiner known answer, hybrid signature verification (positive and negative), a signed network map and the coordinator fingerprint; checked against upstream (06 §9.1) |
| — | [vectors/keyx](vectors/keyx/) | Independent keyx implementation: a fully deterministic exchange in both forms, all intermediate values, InitAuth, the frames in the clear at both cuts; checked against upstream both ways and against a live responder and initiator (06 §9.2) |
| — | [vectors/sealed](vectors/sealed/) | Sealed key-exchange frames (06 §6.4): the keys of a pair, a long message in both cuts and a short one, frame by frame, 15 frames that must be refused, each with its reason; live checks as responder, as initiator, and on WireGuard's path with each frame carried in a compact Deliver (06 §9.3) |
| — | [vectors/relayproto](vectors/relayproto/) | Independent builder for every `relayproto` v2 frame with the magic, the punch key, the call keys and tags, checked against upstream (07 §16) |
| — | [vectors/compact](vectors/compact/) | Compact Delivers (07 §3.16) over UDP and on the stream, 13 of them with a full round trip, one that is longer than it needs to be, the rule for the 24-bit counter, 16 frames that must be refused (07 §16) |
| — | [vectors/mapdelta](vectors/mapdelta/) | Two small maps, their hashes, the change between them written by hand step by step and as upstream makes it, padding, a real sx1 signature, 17 bodies that must be refused, and `map_hash` in a sync request with the report's hash beside it (03 §5.8) |
| — | [vectors/reldelta](vectors/reldelta/) | A `SSDELTA1` delta written by hand with every kind of step, one made by upstream, 17 that must be refused, and a well-formed one that makes another file (10 §4.4) |
| — | [vectors/pins](vectors/pins/) | The key pin of a peer (04 §10.2), the rule that leaves a peer out and what a full store forgets; the JSON of `pins`, `key_changes`, `call_mapped_only`; and, each in a part of its own that a client without the feature skips, `exit_node_id` (exit nodes) and `commit`, `go` and the freshness rule of a manifest (updates) |
| — | [vectors/release](vectors/release/) | A signed manifest and its two signatures: **v0.5.22's**, the newest there was (`10`) |

**Vectors: how to use them.** `expected-output.txt` in each directory is the vector: inputs,
intermediate values and results in hex, readable with this contract alone. The Go program beside
it is what printed it. It is standard library only apart from the upstream packages it checks
itself against, so it **can't be run without an upstream checkout** (`go run .` with `go.mod`'s
`replace` pointing at one, Go 1.27.5): a reader who has only this contract compares with the text
file, and may read the program as one more statement of the rules. In the sections of a file headed
"against …", and in the line `ALL CROSS-CHECKS PASSED`, the program reports checks it made
against upstream's code; there is nothing in them to reproduce.

Each was run for this contract against a clean checkout of the commit on darwin/arm64, and prints its
`expected-output.txt` byte for byte (keyx and sealed bind UDP ports on 127.0.0.1).

- **`suite`, `keyx`, `sealed`, `relayproto`, `compact`, `mapdelta` and `reldelta` did not change**: run against
  v0.6.0 each prints the v0.5.22 file byte for byte (50, 136, 105, 73, 161, 64 and 56 lines). The generators differ
  from v0.5.22's in comments only. (The report in `mapdelta` goes on naming `v0.5.19` as its `client_version`: it
  is an example, and its hashes stay comparable.)
- **`pins`**: the same cases, with the version and commit of this release. Its manifest, and the times it is judged at, are
  v0.5.22's.
- **`release`: the files of the v0.5.22 contract, unchanged**: the v0.5.22 manifest (606 bytes) and its two
  signatures, as upstream has them in `test/contract/release/` at `3724ec6`. Checked with
  `release.Verify` and the compiled-in keys of the tag `v0.6.0`: the bundle verifies, the three binaries it
  names, rebuilt from the tag `v0.5.22`, have its hashes and sizes, and each of the 31,832 single-bit flips of the manifest or either
  signature is rejected. The release keys have not changed. A node that was offered this manifest refuses those of the earlier releases
  as older (10 §3.2).

The rules on time (03 §5.10, 05 §2.5, 06 §7.5, §7.14, 07 §10.1) have no vector: they are about clocks, not bytes.
There is no vector for the gate assertion (11 §5.2): its bytes are given in the chapter, and
the signature is plain Ed25519 over context ‖ payload. The list of top-level domain names that
new node names are checked against is not reproduced either, because its licence isn't upstream's to
pass on; 00 §5.7 says which published version it is, where that comes from, how many names it has and
the SHA-256 of the list in a form anybody can make from it.

## 3. What to read to build one component

All: **00, 01, 06 §2** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03 (§5.8: maps as changes, optional; **§5.10: the mesh's time**), 04 §3–§14 (§10.2: key pins), 05 (§2.5: dates of initiations; §9.1: the guard), 06 (§7.14: messages dated ahead; §6.4, §7.11, §7.12: optional), 07 (node side; §3.16: optional), 09 §4–6, 10 §1–4 & §6 (§4.4: optional), 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps); 05 §12 (exit nodes, optional) |
| **Coordinator** (`master`) | 02, 03 (§5.10: the `Date` header), 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (which peers get an exchange) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |
| **Gate** (`midway`) | 11, 03 (as a node), 12 §12.2 (gate socket) | 01 §8 (route key) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real upstream behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`, `docs/deploy-next.md`) differ from what the code
does; this contract follows the code.

**A client built from the v0.5.22 contract** finds what it has to look at in §4.4.
A client author who wants to know what may be left out reads 00 §9.4.

## 4. Changes since v0.5.22

### 4.1 The changes

| Commit | Component | Change | Where |
|---|---|---|---|
| `77c24a9` | Client | **A relay that falls silent is left within seconds.** A client from whose relay nothing comes while frames wait asks it with BindChecks; after three without an answer the relay is its last choice and gets its frames on the stream. Up to v0.5.22 the pair stayed there much longer | 07 §6.5, §11.3, §11.4 |
| `77c24a9` | Client | After NotRegistered a relay comes after the others for a minute, and relays without the peer are asked in turn | 07 §7, §11.4 |
| `77c24a9` | Client | **A relayed pair starts at the relay** that carried its key exchange, the WireGuard handshake included, and looks for a direct path from there | 07 §11.8; 05 §7.2 |
| `77c24a9` | Client | An Init goes out through a relay as soon as the relay is up; the side with the higher key may start a rotation 2 s early where only the exchanges it starts find a direct way; a rotation of a relayed pair goes to the relay and one other address; a response later than 10 s after the Init isn't taken | 06 §7.3, §7.4, §7.8, §7.9 |
| `77c24a9` | Client | Key-exchange messages that a relay delivers wait for the worker in a lane of their own | 06 §7.5 |
| `77c24a9` | Client | Reconnects to a relay are spread at random over half of the wait | 07 §11.2 |
| `77c24a9` | Client | Userspace device: one initiation at a time for each peer | 05 §2.4 |
| `77c24a9` | Client † | Userspace filter: in a full share, expired and closed flows give way first. Kernel datapath: a connection the rules cut goes on when they allow it again, and one whose address passed to another peer is cut | 04 §13.2, §13.3; 05 §9 |
| `77c24a9` | Client (exit node) † | An exit forwards an ICMP error of a client only about a packet that client was sent | 04 §13.4 |
| `3fc2e6b` | Client † | `down`, `logout` and `ssh server …` fail, with the status, when the result can't be saved; `logout` says when keys are still on the disk, and that the coordinator still lists the node | 12 §12.1.4, §12.1.9, §12.2.4 |
| `3fc2e6b` | Client † | On Linux the managed sshd ends with the daemon, however that ends. Its host key and certificate count only when they are whole and belong together | 09 §5.5, §5.8 |
| `3fc2e6b` | Client | An update that is run again after it was cut short keeps the binary to go back to | 10 §6.2; 12 §12.1.10 |
| `d470472` | Coordinator † | An HTTP/2 request counts until its handler is done and its stream has ended, also one that the client gave up; the next is read when there is room | 03 §2.1; 00 §8.1 |
| `d470472` | Coordinator † | What connections without a current node certificate send is read at a pace per address; port 80 has the pools and paces of the HTTPS port | 03 §2.1; 02 §8.5; 13 §13.8 |
| `d470472` | Coordinator † | A request has at most 224 header fields (500 before); more gets 431 | 03 §2.1; 00 §8.3 |
| `d470472` | Coordinator † | One long sync report at a time for each node; a second one gets 429 with `Retry-After: 1` | 03 §5.3 |
| `d470472` | Coordinator † | For all nodes of one owner together: whole maps one a second after the first 3000, and whole release files one in ten minutes after the first 200 (429) | 03 §3.1, §5.4; 10 §4 |
| `d470472` | Coordinator † | `enroll/poll` refuses a foreign `Origin` with 403, as `enroll/start` does | 02 §4; 03 §4 |
| `d470472` | Coordinator | **A stop answers the open long polls at once**, with 503 and `Retry-After: 1` | 03 §5.4, §5.7; 08 §4.6; 11 §2.3 |
| `d470472` | Coordinator | The body of a web API request has 20 s to arrive (15 before); script, style sheet and logos go out gzipped | 02 §7.4, §8.2 |
| `442a123` | Coordinator | Damage that a power cut leaves in the unsynced end of the audit journal is mended from the log; lost or damaged rows are named in the log and by `master status`; a commit whose journal rows can't be written has not failed | 13 §13.3.1, §13.3.3, §13.3.5 |
| `442a123` | Coordinator † | A backup is written whole or not at all. A restore is put together in `.restore` and moved into place last; it ends every session and registration link, passes over addresses that may have been given out since, and warns of a later backup with a lower sequence | 13 §13.3.4, §13.10; 12 §12.3.4 |
| `bfce46b` | Coordinator, gate | ACME: a certificate that can't be stored is served all the same; the account's URL is logged | 13 §13.8; 01 §3.7 |
| `b020764` | Relay | `relay enroll` polls on through a 429, a 5xx and no answer, until its code expires | 08 §2.1; 02 §4.1 |
| `b020764` | Relay † | When all places before the handshake are taken, the allocation (IPv4 /16, IPv6 /32) that holds the most makes room, if it holds more than 16; limits fill again after the clock was set back | 07 §5.1, §8.4; 01 §5.3 |
| `b020764` | Relay | Deliveries caused by one read of a stream leave together; the log warns at 80 % of an owner's share of the daily cap | 07 §8.5, §9 |
| `56ede42` | Gate † | Refused requests have a pace of their own, past which the client's connection waits; HTTP/2 requests of a connection are taken up one after the other; a full listener makes room in a crowded allocation first | 11 §7, §7.2 |
| `56ede42` | Gate † | Towards an upstream: client headers are compared in a folded form; no trailers; 64 KiB of answer headers at most; a request with a body that the application may not expect is the last on its connection; more idle connections are kept | 11 §7, §9.6 |
| `56ede42` | Gate | A stop ends event streams at once | 11 §7 |
| `3724ec6` | Deployment † | Install scripts keep `*.prev` on a second run, and write the KEK only when it came whole; more alerts and a setting for the host sizes (not described here) | 12 §12.6.3 |
| `3024d1c`, `3c48d8f` | Tests | The vectors of the v0.5.22 contract; three tests that raced | — |

† security-relevant.

### 4.2 Security-relevant changes

Everything marked † above. What each asks of an implementation built elsewhere is in §4.4.

### 4.3 Mixed deployments (v0.5.16 to v0.6.0)

**Every pair works, in either direction**, with the formats that the older side knows: what v0.6.0 does beside
v0.5.16, v0.5.17 or v0.5.18 is what v0.5.19 does, in the chapters (00 §9.3, §9.4; 03 §5.1.3, §9.1; 06 §7.11,
§7.12, §10; 07 §13; 08 §10; 10 §6.3; 11 §9.4 to §9.6) and in one table in the [v0.5.19 README](../v0.5.19/README.md), §4.3 there.
What v0.5.21 and v0.5.22 brought is in §4.3 of the [v0.5.21](../v0.5.21/README.md) and [v0.5.22](../v0.5.22/README.md) READMEs
and holds for v0.6.0 on the newer side.

- **An older client or relay and a v0.6.0 coordinator.** The upstream clients and relays of v0.5.16 to v0.5.22 stay within
  the new limits. When the coordinator stops they get a 503 where the connection was cut before, and ask again as after any
  failed sync (03 §9.1; 08 §10).
- **A silent relay.** Each node chooses its own relay for what it sends. Both ends have to be v0.6.0 for a pair to leave a silent relay
  early in both directions; an older end stays for as long as it did (07 §13).
- **Relayed pairs.** Where a pair starts, and which side starts a rotation, is settled by the newer node alone. The older one
  answers as it always did (06 §7.3, §10).
- **What `v0.6.0` as `client_version` changes: nothing beyond `v0.5.19`** (00 §9.2).
- **Going back** to v0.5.22 needs nothing: state file, store, backup and release directory have the same form (12 §12.5,
  13 §13.5).
- **Updates.** `v0.6.0` orders above `v0.5.22` and its later builds, so `subspace update` installs
  it, once a signed manifest is published, and keeps state and enrollment (10 §6.3).
- **v0.6.0-next** stands to v0.6.0 as it does to v0.5.22: it works with it except between coordinator and gate (11 §9.1).

### 4.4 What an implementation built from the v0.5.22 contract must change

**Client.** To keep exchanging traffic with v0.6.0 components: **nothing**, if a 503 on a long poll is a failed sync to it and
its requests have at most 224 header fields. "—" in the tables marks what upstream does and this contract doesn't ask for.

| # | What | Level | Where |
|---|---|---|---|
| 1 | Take a 503 on a waiting sync for a failed sync like any other: keep the map, ask again | MUST | 03 §5.4 |
| 2 | Keep a request to 224 header fields; don't repeat one that got 431 | MUST | 03 §2.1 |
| 3 | If it gives up HTTP/2 requests and sends others in their place, be ready for those to wait | MUST | 03 §2.1 |
| 4 | If its WireGuard engine keeps the state of one initiation per peer: make one at a time | MUST | 05 §2.4 |
| 5 | Not report a logout as done while the keys are still on the disk | MUST | 12 §12.1.4 |
| 6 | Send `Content-Length` with a sync report | SHOULD | 03 §5.3 |
| 7 | Ask a relay that takes many frames and sends nothing whether it is there, and leave it when it doesn't answer | SHOULD | 07 §6.5 |
| 8 | Put a relay without the peer after the others for a while; start a relayed pair at the relay; start a rotation early | — | 07 §11.4, §11.8; 06 §7.3 |
| 9 | Report `v0.6.0` as `client_version` once it is what this contract describes, by the rule of 00 §9.2. Nothing depends on it | SHOULD | 00 §9.2 |

**Coordinator.**

| # | What | Level | Where |
|---|---|---|---|
| 1 | At a stop, not answer a waiting sync with an early 204: an upstream relay waits 30 s after one. Upstream sends 503 | SHOULD | 03 §5.4 |
| 2 | Keep an ACME certificate in use that can't be stored, rather than order another | — | 13 §13.8 |
| 3 | Count an abandoned request until its handler is done; pace what anonymous connections send, and what one owner's nodes are sent | — | 03 §2.1, §3.1 |
| 4 | For one that opens an upstream store: the rules on a damaged or short audit journal | data-compat | 13 §13.3.5 |

**Relay.** MUST answer BindChecks at any time, as before: v0.6.0 clients leave a relay that doesn't (07 §6.5). SHOULD go on
polling for its enrollment after a 429 or 5xx (08 §2.1).

**Gate.** Nothing on its interfaces to the coordinator and the daemon. A 503 on its configuration poll is a failed call like others
(11 §2.3). Applications behind upstream's gate SHOULD keep idle connections for longer than 90 s (11 §9.6).

**Whoever publishes releases** has nothing to change.

### 4.5 Corrections to the v0.5.22 text

Some citations were a few lines off. What else differs from the v0.5.22 text differs because the code changed.

## 5. Interop hazards worth knowing first

1. **The name.** v0.6.0-next is not a pre-release of v0.6.0 (above). As a version string, `v0.6.0-next` has no place in the order
   of releases, and a client that reports it is taken for one of unknown version (00 §9.2).
2. **A relay that doesn't answer BindCheck** loses its v0.6.0 clients within seconds whenever nothing else comes from it. Up to v0.5.22
   such a fault could go unnoticed (07 §6.5).
3. **What a connection without a current node certificate may do** (since v0.5.22; stricter now). An HTTP/2 stack of one's own that goes
   on assuming 32 requests at once, 1 MiB of body sent ahead or large frames has requests reset or its connection closed
   while it enrolls, and requests it gave up still count. Libraries that go by the settings they are sent don't notice (03 §2.1).
4. **The coordinator's clock is the network's** (since v0.5.21). Nodes follow its `Date` header, so a coordinator
   whose clock is wrong takes them with it, and so does one that sends a cached `Date`; one that sends none leaves them
   to their own clocks.
   Certificates, leases and kernel WireGuard go by each host's system clock as before: every host still needs time
   synchronization (03 §5.10).
5. Items 1–13 of the [v0.5.19 README](../v0.5.19/README.md) (§5 there) still hold, with those of the earlier contracts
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
- The live network was not contacted for this contract, and no signed release of v0.6.0 was seen: what a master serves once one is
  published follows from the code (10 §4.3). No mixed pair of versions was run as programs; what §4.3 says of earlier versions beside
  v0.6.0 follows from the difference between the two commits.
- The vectors and the release checks were run against the tag's commit on darwin/arm64 only,
  with Go 1.27.5. The behavior that is new in v0.6.0 has no vector: it is about when and where, not about bytes. It was read in
  the code and in upstream's tests, not measured.
- Example addresses in maps, filter vectors and SSH examples are private ranges taken from
  upstream tests (`10.96.0.0/12` and its subnets) or documentation ranges; they do not
  describe any deployment. The deployment scripts are described only as far as earlier
  contracts did; account, instance and bucket names are not part of this contract.
- **Citations.** The citations of the v0.5.22 contract (4,182 passages) were carried to `v0.6.0` by git's
  diff hunks (`git diff -U0`), and the 353 passages that touch lines this release changed were read again, and the text or the
  lines corrected where they had changed. Every range cited in the chapters now (4,012 different ones) lies within its
  file at `3724ec6`. Citations of lines this release did not change were not read again.
