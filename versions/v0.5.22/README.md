<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.22 — interface contract

This directory specifies every externally observable interface of subspace as of upstream tag
**`v0.5.22`** (commit `3447d07` on branch `main`): wire formats, HTTP APIs, cryptographic
protocols, certificate profiles, timers, local interfaces and the behavior each component must
exhibit so that an independently built client, coordinator (`master`), relay or gate (`midway`)
interoperates with the real v0.5.22 implementations of the others.

v0.5.22 is the eighth release of the redesigned network (tags `v0.5.15` … `v0.5.22`). It is 11
commits after v0.5.21, whose contract, [`../v0.5.21/`](../v0.5.21/README.md), lists what changed
before. **No message, frame, field, header or capability changed.** What changed is how much of anything one
connection, node or owner may ask for, how a receiver remembers messages that are dated ahead of its clock, and what
a Linux client's packet tables hold on to (§4 below). Every mix of components of v0.5.16 to v0.5.22
works (§4.3).

This directory is complete by itself: nothing in it has to be looked up in the v0.5.21 contract, except
the history.

**Version names.** As in the earlier contracts: "v0.5.14 and earlier" (or "the old network")
means the design that tags up to `v0.5.14` carry; there is **no compatibility** with it in either
direction. The contract named v0.6.0-next is older than v0.5.16 despite its number. Text that names
one of the releases v0.5.16 to v0.5.21 as the one that brought something in, with nothing said of a later change,
describes v0.5.22 as well; so do sentences about mixed pairs that say "v0.5.19" or "v0.5.21" for the newer side.

## 1. Release identity

| Item | Value |
|---|---|
| Contract name | `v0.5.22` |
| Upstream commit | `3447d07` (`3447d0738a5564b1d7dbab4da0453a5848b52c67`), tag `v0.5.22` (an **annotated**, signed tag, 2026-12-23T20:21:17Z), on branch `main` |
| Ancestry | `70205de` (tag `v0.5.21`) → 11 commits, no merge → `3447d07` (tag `v0.5.22`): `6fd8b21` (#48), `f200d9c` (#49), `dfa1b63` (#50), `806f629` (#51), `3eaeb45` (#52), `b2c7f3e` (#53), `affe51c` (#54), `1b0fd78` (#55), `d4d3f00` (#56), `8c97c55` (#57), `3447d07` (#58). The first two are tests |
| Version string | **`v0.5.22`**, a release `vX.Y.Z` (see `00` §9.2, `10` §3.1). Builds of other commits made by `scripts/deploy-next.sh` link `git describe --tags --always --dirty` into `core.Version` (`v0.5.22-N-g<hash>`, `-dirty` if built from a modified tree; before the tag was made the same commits described themselves as `v0.5.21-N-g<hash>`); the version gates place such a build at its release |
| Toolchain | **Go 1.27.5**, as for v0.5.18 to v0.5.21, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.22"`; everything is built twice and the two builds must be the same (10 §7.1) |
| Build image | That of v0.5.19, unchanged: `deploy/build/Dockerfile` on `busybox:1.36.1-musl` pinned by digest, with the go.dev Go 1.27.5 archive checked by hash (10 §7.1; the hashes are in the [v0.5.19 README](../v0.5.19/README.md#1-release-identity)). The bytes of a binary don't depend on it |
| Signed release | **yes**: manifest `version` `v0.5.22`, `sequence` 1798057910, created `2026-12-23T20:31:50Z`, expires `2027-06-21T20:31:50Z`, `commit` `3447d0738a5564b1d7dbab4da0453a5848b52c67` and `go` `go1.27.5`, with `subspace` for darwin/arm64, linux/amd64 and linux/arm64 (`10` §1.2, §7.2; [`vectors/release/`](vectors/release/)). `master`, `relay` and `midway` are not in the manifest, and there is **no Windows build** in it |

Reference hashes. The nine binaries were rebuilt for this contract from `git archive` of the commit,
outside a repository (`-buildvcs=false`), natively, with the flags above and the go.dev Go 1.27.5 on
darwin/arm64 (the Linux targets cross-compiled). All nine **equal** the `SHA256SUMS` of the
publisher's own build, which was made in the container, and the three `subspace` hashes **equal**
those of the signed manifest. The live network was not queried.

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `b62797e398588d978edb4df5020a9a6fb7a897c50bd6afbfe7d46c36c0a83126` |
| `subspace` | linux/amd64 | `e401c28221eb9f6b07c2b1e1ea24b0363e9f939497a81e08886489b3e3178d78` |
| `subspace` | linux/arm64 | `4afd79eb5e8d388048ebba80dd97372df202b252057b0c62b9933712779e6886` |
| `master` | linux/amd64 | `cf94bd051d4ebeeb73801f0605e388591699394cb421d85428f165a42dfc3a43` |
| `master` | linux/arm64 | `9785a62dd851f23a3464c972f173ab1ce44d6caeeee06e909cbac5e52a26a840` |
| `relay` | linux/amd64 | `780b957c8a26891766c681cbdbf508dbd63f338d1d2932ac61308b7ecfd2577f` |
| `relay` | linux/arm64 | `d48e2a9221ebc088c49b6ac1813864c76d412561a0f97898ceddd6f1601c5540` |
| `midway` | linux/amd64 | `af6667f778733d3946dfc3d51d6596c8cdab860c3f87e2e4cf4b9e6b50f227e8` |
| `midway` | linux/arm64 | `a990f3c9c602e7173f18a53e1e5a3b3572161b5793a920e18159241863cedf53` |

## 2. Documents

| # | Document | Contents |
|---|---|---|
| 00 | [Overview](00-overview.md) | Architecture, trust model, key inventory, naming and reserved names (with where to get the list of top-level domains, §5.7), identifiers, wire encoding conventions, HTTP conventions, capabilities, peer caps and version gates (§9.2), the five optional things of v0.5.19 in one table, and what a client without them owes (§9.4) |
| 01 | [PKI](01-pki.md) | CA hierarchy, certificate profiles, every TLS connection and its SNI, coordinator fingerprint over the sx1 identity key, revocation, how many certificates are on record (§7.2, new), non-X.509 keys and their signing contexts, key sealing |
| 02 | [Enrollment and web](02-enrollment-and-web.md) | Device-code enrollment, WebAuthn relying party, bound ceremonies and what an approver is asked again at the commit (§6.11), sessions, registration links, rate limits (incl. the one on names, §7.6 (e)), full web HTTP surface |
| 03 | [Node API](03-node-api.md) | Every node-facing `/api/v1` endpoint, connection pools, what one connection may carry (§2.1), SNI, rate limits, sync long-poll and capabilities, a map as changes (§5.8), compressed answers (§5.9), the mesh's time (§5.10), renewal, service certificates, **the bounds for all nodes of one owner (§8.1, new)**, client sync loop |
| 04 | [Network map and policy](04-netmap-and-policy.md) | How the master builds each node's map (roles, exit nodes, `caps`, names a record's short name holds, which reported endpoints are passed on); the map signature and how a client accepts a map, the keys pinned by node id, and what a full store of them forgets (§10.2); mesh ranges, peers, packet filter, mesh DNS |
| 05 | [Datapath](05-datapath.md) | WireGuard conformance, how initiations are dated (§2.5), handshake budgets, interface, ports, several datagrams at a time (§4.3), peers, roaming, PSK installation, a kernel peer whose handshakes stop (§7.5, new), kernel vs userspace, guards (§9.1: before the host's own NAT), unreachable routes, sleep and network changes, exit nodes and their limits (§12) |
| 06 | [Crypto suite and keyx](06-suite-and-keyx.md) | The sx1 suite; the keyx PSK exchange (types `0x11`–`0x14`, InitAuth, "SQ" framing in the clear and sealed (§6.4), engine timers and budgets, sealed exchanges (§7.11), WireGuard's path (§7.12), all of it together (§7.13)); **messages dated ahead of the receiver's clock, for the exchange, WireGuard and punches alike (§7.14, new)**; test vectors |
| 07 | [Relay protocol](07-relay-protocol.md) | `relayproto` v2 frames and MACs, the compact Deliver (§3.16), bindings, punch probes, node↔relay TLS and UDP, tickets, caps, one Status per burst (§7), client path selection |
| 08 | [Relay ↔ coordinator](08-relay-coordinator.md) | Relay tranche and enrollment, `/api/v1/relay/sync`, the size of a relay's configuration (§4.7, new), ticket key and rotation, ticket bundles, denylist, relay state and CLI |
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
| — | [vectors/release](vectors/release/) | The signed v0.5.22 manifest and its two signatures (`10`) |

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
  v0.5.22 each prints the v0.5.21 file byte for byte (50, 136, 105, 73, 161, 64 and 56 lines). The generators differ
  from v0.5.21's in comments only. (The report in `mapdelta` goes on naming `v0.5.19` as its `client_version`: it
  is an example, and its hashes stay comparable.)
- **`pins`**: the same cases, with the values of this release (version, commit, times).
- `release`: **changed**, as with every release: the v0.5.22 manifest (606 bytes) and its two
  signatures, byte for byte as `scripts/publish.sh v0.5.22` signed them (10 §3). Checked with
  `release.Verify` and the compiled-in keys of the tag: the bundle verifies, the three binaries it
  names have its hashes and sizes, and each of the 31,832 single-bit flips of the manifest or either
  signature is rejected. The release keys have not changed: the manifests of v0.5.16 to v0.5.21 in the
  earlier contracts still verify under them. A node that was offered the v0.5.22 manifest refuses the six older
  ones as older (10 §3.2).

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

**A client built from the v0.5.21 contract** finds what it has to look at in §4.4.
A client author who wants to know what may be left out reads 00 §9.4.

## 4. Changes since v0.5.21

### 4.1 The changes

| Commit | Component | Change | Where |
|---|---|---|---|
| `dfa1b63` | Coordinator † | A request's headers hold 16 KiB (64 before; more gets 431), an HTTP/2 frame 16 KiB (1 MiB). A connection without a node's current certificate has 4 requests open at once (32) and 64 KiB of request bodies on the way (1 MiB) | 03 §2.1; 00 §8.1, §8.3; 01 §5.1; 13 §13.8 |
| `affe51c` | Coordinator † | Requests on such connections are paced per client address: 100 at once, then 20 a second; one that comes faster is answered half a second later, and none is refused for it | 03 §2.1; 02 §8.5 |
| `affe51c` | Coordinator † | A request is refused for its caller or for a limit before its body is read. On the web API the answer can be 401 or 429 where it was 408 or 413 | 02 §7.4, §7.6; 00 §8.3 |
| `806f629` | Coordinator † | **Certificates on record.** A service certificate is refused with 429 and `Retry-After` at 256 unexpired certificates for the node, or 2048 for all nodes of its owner, the revoked ones counted. A renewal is never refused for it, and neither is anything that revokes | 01 §7.2; 03 §8.1; 13 §13.3.7 |
| `806f629` | Coordinator † | **Renames** by a node or its owner: two at once, then one a day for each node (one in 2 hours before); 120 at once, then one in 2 hours for all nodes of one owner; not while the certificates that a rename revokes could not be issued again | 00 §5.7; 03 §12.2; 02 §7.8; 13 §13.6.4 |
| `806f629` | Coordinator † | What an owner's nodes add to the journal with service certificates and renames has a budget of its own, about 8.5 MiB a day; past it these two calls get 429 | 03 §8.1; 02 §7.9; 13 §13.3.6 |
| `affe51c` | Coordinator † | SSH host certificates are also limited per owner: 1000 at once, then one a minute | 09 §4.3; 03 §3.1 |
| `affe51c` | Coordinator † | `key_changes` in a report: only ids of the node's own peers count, and the operator's log has them once an hour for each node | 03 §5.3; 13 §13.9.2 |
| `affe51c` | Coordinator | A map is sent as changes only for a request that lists `map-delta` itself, as the rule always was | 03 §5.4, §5.8 |
| `d4d3f00` | Coordinator † | Peers are told a node's `client_version` only if it has the form of a build's; any other string is left out | 00 §9.2; 04 §5 |
| `affe51c` | Coordinator | `node demote` refuses a move with which the node would answer for a DNS record's short name, unless `-force` is given | 04 §5.1; 13 §13.6.4 |
| `affe51c` | Coordinator, gate | A route's jail lasts 876000h at most; a stored route with a longer one is not served until it is corrected | 11 §2.2; 13 §13.2.10 |
| `affe51c` | Coordinator, gate | ACME: a certificate that has ended or not begun by the host's clock doesn't replace one that is valid; one that is due for renewal is served from the start until there is another | 13 §13.8; 11 §7 |
| `dfa1b63` | Coordinator † | The service may use three quarters of the host's memory (`MemoryMax=75%`), and the runtime has a soft limit below that | 13 §13.9.1; 12 §12.6.3 |
| `d4d3f00` | Client † | **Messages dated ahead.** Times more than 10 s ahead of the receiver's clock, in InitAuths, WireGuard initiations (userspace datapath), Punch2s and punch calls, are remembered one by one, up to 256 for each peer, and don't move what later ones are held against. Each is still taken once. A peer whose clock was ahead is heard as soon as it is right | 06 §7.14, §7.5; 05 §2.5; 07 §3.12, §10.1, §10.2 |
| `d4d3f00` | Client | On the kernel datapath, a peer whose handshakes have stopped for 190 s while its key exchanges complete is configured again | 05 §7.5 |
| `d4d3f00` | Client † | The mesh's time: asked for at once when the tunnel starts; a saved time counts for one start, and only one that the coordinator told in that run is saved; a slow answer settles nothing; short steps that add up to more than 2 minutes in 10 are logged | 03 §5.10; 12 §12.5.1 |
| `d4d3f00` | Client, relay † | No redirect of the coordinator's is followed. Slashes at the end of its URL are dropped. An enrollment is polled every 1 to 60 s, whatever `interval` says | 00 §8.5; 03 §3; 02 §4.1; 08 §4.6 |
| `1b0fd78` | Client † | **A node held to its exit stays held while its daemon restarts**, for 60 s at most (Linux) | 04 §12.9; 05 §12.2, §12.5; 12 §12.1.16 |
| `1b0fd78` | Client (exit node) † | An exit limits how fast each client opens connections: as many at once as it may hold, then 100 a second, or fewer on a small connection table. What the kernel can't limit is in the status, as `exit_serve_warning` | 05 §12.3; 04 §13.4; 12 §12.2.5 |
| `1b0fd78` | Client † | Kernel datapath: a TCP connection toward the mesh begins with a SYN; what the kernel took up while the policy table was gone is forgotten; the counts of a source's connections outlast a new table, and only a connection's first packet is counted; a table that is removed is put back three times at once, then at a pace | 05 §9; 04 §13.3 |
| `1b0fd78` | Client † | Userspace filter: the first fragment of an IPv4 packet is dropped, as the later ones always were | 04 §13.2; 05 §9 |
| `1b0fd78` | Client † | The DNS stub asks each resolver under a query id of its own making | 04 §14.3 |
| `806f629` | Relay | A configuration over the 4 MiB a relay reads is an error of its own: the relay says so and keeps the one it has. The coordinator's log warns from 3 MiB on | 08 §4.7; 13 §13.9.2 |
| `8c97c55` | Relay † | An address, or an IPv6 /48, that holds all its places before the handshake makes room for its next connection with its own oldest, once that is a second old; the next one was refused before | 07 §5.1; 01 §5.3 |
| `3eaeb45` | Gate † | Answers being compressed hold a quarter of the memory bound at most, one client's half of that, one site's three quarters; one over it goes out as the upstream sent it | 11 §7, §7.2 |
| `3eaeb45`, `8c97c55` | Gate † | Over its memory bound the gate closes the connections that hold the most, on the sites that hold the most, and one with a request at an upstream last; when there is room again, requests on connections that hold nothing are read first | 11 §7.2 |
| `8c97c55` | Gate † | More headers that other proxies set are taken off a request. Failed handshakes are logged once a minute for each client | 11 §7 |
| `b2c7f3e` | Coordinator, client | Every HTTP route, and every command of the daemon's socket, is in one table with who may call it. Who may call what is the same | 13 §13.8; 12 §12.2.4 |
| `3447d07` | Release tooling † | Unless the publisher overrides it, a release is built only from a commit on the public `main` that its signed, pushed tag names, and twice, in the build image and on the publisher's machine | 10 §7.1, §7.3, §7.4 |
| `6fd8b21`, `f200d9c` | Tests | Three tests; the vectors of the v0.5.21 contract | — |

† security-relevant.

### 4.2 Security-relevant changes

Everything marked † above. What each asks of an implementation built elsewhere is in §4.4.

### 4.3 Mixed deployments (v0.5.16 to v0.5.22)

**Every pair works, in either direction**, with the formats that the older side knows: what v0.5.22 does beside
v0.5.16, v0.5.17 or v0.5.18 is what v0.5.19 does, in the chapters (00 §9.3, §9.4; 03 §5.1.3, §9.1; 06 §7.11,
§7.12, §10; 07 §13; 08 §10; 10 §6.3; 11 §9.4, §9.5) and in one table in the [v0.5.19 README](../v0.5.19/README.md), §4.3 there.
What v0.5.21 brought, the dates by the coordinator's clock, is in §4.3 of the [v0.5.21 README](../v0.5.21/README.md) and holds
for v0.5.22 on the newer side.

- **An older client or relay and a v0.5.22 coordinator.** The upstream clients and relays of v0.5.16 to v0.5.21 stay within
  the limits on headers, frames and requests without a change (03 §9.1). What is new to them is a 429 on
  `service-cert`, `rename` and `ssh-host-cert`, which they know from those calls already.
- **Dates ahead of a clock.** A v0.5.22 node hears a peer whose clock was ahead as soon as that clock is right, whatever
  release the peer runs (on the kernel datapath, whose WireGuard takes times strictly in order, by way of 05 §7.5). An older
  node, as the receiver, hears one of any release only when the peer's times have passed the latest it took, or that one is
  more than 2 min 5 s ahead (2 min up to v0.5.20, and there not for WireGuard's initiations: 05 §2.5) (06 §10; 07 §13).
- **Client versions.** A v0.5.22 coordinator leaves out a version that isn't a build's. An upstream client of any release treats
  the peer as one of unknown version, as it did when it was sent such a string.
- **What `v0.5.22` as `client_version` changes: nothing beyond `v0.5.19`** (00 §9.2).
- **Going back** to v0.5.21 needs nothing: state file, store, backup and release directory have the same form (12 §12.5,
  13 §13.5).
- **Updates.** `v0.5.22` orders above `v0.5.21` and its later builds (`v0.5.21-N-g…`), so `subspace update` installs
  it and keeps state and enrollment. The update that brings v0.5.22 is still carried out by the version before, so a node's
  hold on its exit (04 §12.9) begins with the restart after that one.

### 4.4 What an implementation built from the v0.5.21 contract must change

**Client.** To keep exchanging traffic with v0.5.22 components: **nothing**, if it uses an HTTP library that goes by the
HTTP/2 settings it is sent, and its requests carry less than 16 KiB of headers.

| # | Requirement | Level | Where |
|---|---|---|---|
| 1 | Keep to the HTTP/2 settings and windows the coordinator announces, and count on no more than 4 requests at once on a connection without a current node certificate | MUST | 03 §2.1 |
| 2 | Keep the headers of a request under 16 KiB; don't repeat a request that got 431 | MUST | 03 §2.1 |
| 3 | On a 429 from `service-cert` or `rename`, go on with the certificates it has and don't ask again before `Retry-After` is over; never renew or enroll again to get past it | MUST | 03 §8.1, §12.2; 01 §7.2 |
| 4 | Report a `client_version` with the form of a build's, if peers are to ask it for a direct path by a punch call, or to start a new key exchange when its version changes | MUST | 04 §5; 00 §9.2 |
| 5 | Take a peer without a `client_version` for one of unknown version | MUST | 03 §5.3 |
| 6 | If it saves the mesh's time: remove the file when it is read, and save only a time that the coordinator told in that run | MUST | 03 §5.10; 12 §12.5.1 |
| 7 | Remember times more than 10 s ahead of its own one by one, apart from the mark or window of the others | SHOULD | 06 §7.14, §8 item 33; 05 §2.5; 07 §10.1 |
| 8 | On a WireGuard engine that takes timestamps strictly in order, the kernel's for one, configure a peer again whose handshakes stop while its key exchanges complete | SHOULD | 05 §7.5 |
| 9 | Follow no redirect on a call to the coordinator; poll an enrollment every 1 to 60 s, whatever `interval` says | SHOULD | 00 §8.5; 02 §4.1; 03 §3 |
| 10 | Allow for half a second more in the timeouts of calls made without a current certificate | SHOULD | 03 §2.1 |
| 11 | When its internet traffic is held to an exit, keep it held while the client itself restarts, by something that ends by itself | SHOULD | 04 §12.9; 05 §12.5 |
| 12 | As an exit node: bound how fast each client opens connections, too | SHOULD | 05 §12.3 |
| 13 | Let no IPv4 fragment in through a filter that judges packets by their ports; with one built on connection tracking, begin TCP toward the mesh with a SYN only and forget what was taken up while the filter was gone | SHOULD | 05 §9; 04 §13.2, §13.3 |
| 14 | Forward DNS queries under an id of its own for each resolver | SHOULD | 04 §14.3 |
| 15 | Report `v0.5.22` as `client_version` once it is what this contract describes, by the rule of 00 §9.2. Nothing depends on it | SHOULD | 00 §9.2 |

**Coordinator.**

| # | Requirement | Level | Where |
|---|---|---|---|
| 1 | Keep a relay's configuration under the 4 MiB a relay reads, without leaving a revoked certificate out of it; tell the operator before it gets there (SHOULD) | MUST | 08 §4.7 |
| 2 | If it bounds the certificates on record: refuse no renewal and nothing that revokes for it | MUST | 13 §13.3.7; 01 §7.2 |
| 3 | Count on no redirect being followed on the node API, and on no `interval` above 60 being kept | MUST | 00 §8.5; 02 §4.1 |
| 4 | Bound the unexpired certificates on record for each node and each owner | SHOULD | 01 §7.2 |
| 5 | Pass a `client_version` on to peers only if it has the form of a build's | SHOULD | 04 §5 |
| 6 | Look at the caller and at the limits before reading a request's body | SHOULD | 02 §7.4 |
| 7 | Check a node's move to another tranche for the DNS records its name would hide there | SHOULD | 04 §5.1 |
| 8 | Keep an ACME certificate that is valid rather than take one that is outside its dates | SHOULD | 13 §13.8 |

**Relay.** MUST keep the configuration it has when an answer is larger than it reads, and use no part of that answer; MUST read
at least 4 MiB; SHOULD tell the operator that this is what happened (08 §4.7). SHOULD follow no redirect (08 §4.6) and
keep the pause between enrollment polls within 1 to 60 s (08 §2.1). SHOULD let a source that holds
its share of the places before the handshake make room with its own oldest connection (07 §5.1).

**Gate.** MUST take a jail of up to 876000h (11 §2.2). SHOULD take at least the listed headers off a request (11 §7), close
connections with nothing at an upstream first, and not hold an answer back for want of memory to compress it (11 §7.2). The client daemon of a gate host SHOULD read a
configuration of well over 4 MiB (11 §2).

**Whoever publishes releases** has nothing to change in what a node is given. That the version names a public commit is what
upstream's tool now insists on (10 §7.3).

### 4.5 Corrections to the v0.5.21 text

| # | What the v0.5.21 text said | Now | Where |
|---|---|---|---|
| 1 | A path that isn't clean gets a 301 to the clean one | It gets a 307, from the Go 1.27 that the releases are built with | 00 §8.2 |
| 2 | Clients SHOULD wait as long as `Retry-After` says (in 00 only; 03 had it as a MUST) | MUST, but for `ssh-host-cert`, where it is a SHOULD | 00 §8.4; 03 §3.1; 09 §4.3 |
| 3 | Every answer carries a `Date` | Every answer of a handler does; what the HTTP server refuses before one may come without | 00 §8.4; 03 §2.1 |

Some citations were a few lines off, too. Everything else that differs from the v0.5.21 text differs because the code changed.

## 5. Interop hazards worth knowing first

1. **What a connection without a current node certificate may do** (new in v0.5.22). An HTTP/2 stack of one's own that goes
   on assuming 32 requests at once, 1 MiB of body sent ahead or large frames has requests reset or its connection closed
   while it enrolls. Libraries that go by the settings they are sent don't notice (03 §2.1).
2. **The coordinator's clock is the network's** (since v0.5.21). Nodes follow its `Date` header, so a coordinator
   whose clock is wrong takes them with it, and so does one that sends a cached `Date`; one that sends none leaves them
   to their own clocks.
   Certificates, leases and kernel WireGuard go by each host's system clock as before: every host still needs time
   synchronization (03 §5.10).
3. Items 1–13 of the [v0.5.19 README](../v0.5.19/README.md) (§5 there) still hold, with those of the earlier contracts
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
  release directory, and what a master serves once v0.5.22 is published follows from the code
  (10 §4.3). No mixed pair of versions was run as programs; what §4.3 says of earlier versions beside v0.5.22 follows from the
  difference between the two commits, which was read in full.
- The vectors and the release checks were run against an export of the tag on darwin/arm64 only,
  with Go 1.27.5.
- Example addresses in maps, filter vectors and SSH examples are private ranges taken from
  upstream tests (`10.96.0.0/12` and its subnets) or documentation ranges; they do not
  describe any deployment. The deployment scripts are described only as far as earlier
  contracts did; account, instance and bucket names are not part of this contract.
- **Citations.** The citations of the v0.5.21 contract (3,962 passages) were carried to `v0.5.22` by git's
  diff hunks (`git diff -U0`), and for each the text of the cited lines at the two commits was compared: all but 374
  are byte-identical. Those 374 were read again, and the text or the lines corrected where they had changed. Every range
  cited in the chapters now (3,933 different ones) lies within its file at `3447d07`. Citations of lines this
  release did not change were not read again.
