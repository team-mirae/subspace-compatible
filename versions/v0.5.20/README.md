<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.20 — interface contract

This directory specifies every externally observable interface of subspace as of upstream tag
**`v0.5.20`** (commit `6e1fb4a` on branch `main`): wire formats, HTTP APIs, cryptographic
protocols, certificate profiles, timers, local interfaces and the behavior each component must
exhibit so that an independently built client, coordinator (`master`), relay or gate (`midway`)
interoperates with the real v0.5.20 implementations of the others.

v0.5.20 is the sixth release of the redesigned network (tags `v0.5.15` … `v0.5.20`). It is 8
commits after v0.5.19, whose contract, [`../v0.5.19/`](../v0.5.19/README.md), lists what changed
before. **Nothing on the wire changed:** no message, frame, field, header, capability, limit or timer. What a
client author has to look at is one rule about the keys a client remembers (04 §10.2). The rest is a
line of `subspace status` on a terminal, the logo and the mascot, and corrected documents. Every mix of
components of v0.5.16 to v0.5.20 works (§4.3).

This directory is complete by itself: nothing in it has to be looked up in the v0.5.19 contract, except
the history.

**Version names.** As in the earlier contracts: "v0.5.14 and earlier" (or "the old network")
means the design that tags up to `v0.5.14` carry; there is **no compatibility** with it in either
direction. The contract named v0.6.0-next is older than v0.5.16 despite its number. Text that names
one of the releases v0.5.16 to v0.5.19 as the one that brought something in, with nothing said of a later change,
describes v0.5.20 as well; so do sentences about mixed pairs that say "v0.5.19" for the newer side.

## 1. Release identity

| Item | Value |
|---|---|
| Contract name | `v0.5.20` |
| Upstream commit | `6e1fb4a` (`6e1fb4a3a380c468846dfee7fc9bf50c353e6ea7`), tag `v0.5.20` (an **annotated** tag, 2026-12-22T17:54:36Z), on branch `main` |
| Ancestry | `90cb22d` (tag `v0.5.19`) → 8 commits, no merge → `6e1fb4a` (tag `v0.5.20`): `963d225`, `d946764`, `ff9f1b8`, `232592f`, `41b892d`, `4ba743a`, `cadd223`, `6e1fb4a` |
| Version string | **`v0.5.20`**, a release `vX.Y.Z` (see `00` §9.2, `10` §3.1). Builds of other commits made by `scripts/deploy-next.sh` link `git describe --tags --always --dirty` into `core.Version` (`v0.5.20-N-g<hash>`, `-dirty` if built from a modified tree; before the tag was made the same commits described themselves as `v0.5.19-N-g<hash>`); the version gates place such a build at its release |
| Toolchain | **Go 1.27.5**, as for v0.5.18 and v0.5.19, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.20"`; everything is built twice and the two builds must be the same (10 §7.1) |
| Build image | That of v0.5.19, unchanged: `deploy/build/Dockerfile` on `busybox:1.36.1-musl` pinned by digest, with the go.dev Go 1.27.5 archive checked by hash (10 §7.1; the hashes are in the [v0.5.19 README](../v0.5.19/README.md#1-release-identity)). The bytes of a binary don't depend on it |
| Signed release | **yes**: manifest `version` `v0.5.20`, `sequence` 1797962282, created `2026-12-22T17:58:02Z`, expires `2027-06-20T17:58:02Z`, `commit` `6e1fb4a3a380c468846dfee7fc9bf50c353e6ea7` and `go` `go1.27.5`, with `subspace` for darwin/arm64, linux/amd64 and linux/arm64 (`10` §1.2, §7.2; [`vectors/release/`](vectors/release/)). `master`, `relay` and `midway` are not in the manifest, and there is **no Windows build** in it |

Reference hashes. The nine binaries were rebuilt for this contract from `git archive v0.5.20`,
outside a repository (`-buildvcs=false`), natively, with the flags above and the go.dev Go 1.27.5 on
darwin/arm64 (the Linux targets cross-compiled). All nine **equal** the `SHA256SUMS` of the
publisher's own build, which was made in the container, and the three `subspace` hashes **equal**
those of the signed manifest. The live network was not queried.

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `d76779368371d0abbf887d30e8581dc381b65f004717c362dc19b474cecaf1f7` |
| `subspace` | linux/amd64 | `b7ea9f4413572bf65311c848effcd0af8ee9088c2bfeaca57c105f63e91b15e9` |
| `subspace` | linux/arm64 | `8f9e74f3fb8c5de24b164db496b585069e9d2b29cd7725adf009f978c83e9816` |
| `master` | linux/amd64 | `b87b7369cd99a2cbf2b22f226ba9efe5c0d562e7a37443cee35bbb7c9f0d3943` |
| `master` | linux/arm64 | `f4fac0f836a8c10dd14b29ab7403e2e94fa6a7c01841e2e5631820d03cca7de9` |
| `relay` | linux/amd64 | `318681827243942ff36d273358e1b40d4a2a724c4367c5f4403885d4a800aa46` |
| `relay` | linux/arm64 | `4ff6079381f65197560d5742fec6d56a468784150f524f7723ef88dca74525b9` |
| `midway` | linux/amd64 | `8d67e98422ed1a3f404f6645a27dff48cb9a0a6c598bb9f98b99b79b9d21a38e` |
| `midway` | linux/arm64 | `8c00dc030daa9cc8bb15f1231c6a82121985932c3ca7a4136270f196d88204d7` |

## 2. Documents

| # | Document | Contents |
|---|---|---|
| 00 | [Overview](00-overview.md) | Architecture, trust model, key inventory, naming and reserved names (with where to get the list of top-level domains, §5.7), identifiers, wire encoding conventions, HTTP conventions, capabilities, peer caps and version gates (§9.2), the five optional things of v0.5.19 in one table, and what a client without them owes (§9.4) |
| 01 | [PKI](01-pki.md) | CA hierarchy, certificate profiles, every TLS connection and its SNI, coordinator fingerprint over the sx1 identity key, revocation, non-X.509 keys and their signing contexts, key sealing |
| 02 | [Enrollment and web](02-enrollment-and-web.md) | Device-code enrollment, WebAuthn relying party, bound ceremonies and what an approver is asked again at the commit (§6.11), sessions, registration links, rate limits (incl. the one on names, §7.6 (e)), full web HTTP surface |
| 03 | [Node API](03-node-api.md) | Every node-facing `/api/v1` endpoint, connection pools, SNI, rate limits, sync long-poll and capabilities, a map as changes (§5.8), compressed answers (§5.9), renewal, service certificates, client sync loop |
| 04 | [Network map and policy](04-netmap-and-policy.md) | How the master builds each node's map (roles, exit nodes, `caps`, names a record's short name holds, which reported endpoints are passed on); the map signature and how a client accepts a map, **the keys pinned by node id, and what a full store of them forgets (§10.2)**; mesh ranges, peers, packet filter, mesh DNS |
| 05 | [Datapath](05-datapath.md) | WireGuard conformance, handshake budgets, interface, ports, several datagrams at a time (§4.3), peers, roaming, PSK installation, kernel vs userspace, guards (§9.1: before the host's own NAT), unreachable routes, sleep and network changes, exit nodes (§12) |
| 06 | [Crypto suite and keyx](06-suite-and-keyx.md) | The sx1 suite; the keyx PSK exchange (types `0x11`–`0x14`, InitAuth, "SQ" framing in the clear and sealed (§6.4), engine timers and budgets, sealed exchanges (§7.11), WireGuard's path (§7.12), all of it together (§7.13)); test vectors |
| 07 | [Relay protocol](07-relay-protocol.md) | `relayproto` v2 frames and MACs, the compact Deliver (§3.16), bindings, punch probes, node↔relay TLS and UDP, tickets, caps, one Status per burst (§7), client path selection |
| 08 | [Relay ↔ coordinator](08-relay-coordinator.md) | Relay tranche and enrollment, `/api/v1/relay/sync`, ticket key and rotation, ticket bundles, denylist, relay state and CLI |
| 09 | [SSH](09-ssh.md) | SSH CAs, certificate profiles, forwarding policy, superadmin access, touch approval, managed and system sshd, `subspace ssh` |
| 10 | [Release and update](10-release-and-update.md) | Signed manifest, release keys (unchanged), version ordering, freshness, update endpoints and flow, release deltas (§4.4, §5.4), the build in a container, what the publisher checks in a manifest (§7.3) |
| 11 | [midway](11-midway.md) | Gate config and long-poll, gate-only socket, assertions, `/midway/authorize`, the daemon `gate` call, midway's request handling and its limits (§7.2), coordinator ↔ gate compatibility |
| 12 | [Local interfaces](12-local-interfaces.md) | CLIs of `subspace`, `master`, `relay` and `midway`, daemon control socket, `Status` (with `pq_path`, §12.2.5), **what a terminal shows and a pipe doesn't (§12.1.5, §12.1.18)**, state files, service units, environment variables |
| 13 | [Coordinator internals](13-coordinator-internals.md) | Data model, store and journal, `master init`, admin commands (incl. `policy set -moved`), KEK, TLS and ACME, background jobs, IP allocation |
| — | [vectors/suite](vectors/suite/) | Independent sx1 implementation: hash, KDF, KEM combiner known answer, hybrid signature verification (positive and negative), a signed network map and the coordinator fingerprint; checked against upstream (06 §9.1) |
| — | [vectors/keyx](vectors/keyx/) | Independent keyx implementation: a fully deterministic exchange in both forms, all intermediate values, InitAuth, the frames in the clear at both cuts; checked against upstream both ways and against a live responder and initiator (06 §9.2) |
| — | [vectors/sealed](vectors/sealed/) | Sealed key-exchange frames (06 §6.4): the keys of a pair, a long message in both cuts and a short one, frame by frame, 15 frames that must be refused, each with its reason; live checks as responder, as initiator, and on WireGuard's path with each frame carried in a compact Deliver (06 §9.3) |
| — | [vectors/relayproto](vectors/relayproto/) | Independent builder for every `relayproto` v2 frame with the magic, the punch key, the call keys and tags, checked against upstream (07 §16) |
| — | [vectors/compact](vectors/compact/) | Compact Delivers (07 §3.16) over UDP and on the stream, 13 of them with a full round trip, one that is longer than it needs to be, the rule for the 24-bit counter, 16 frames that must be refused (07 §16) |
| — | [vectors/mapdelta](vectors/mapdelta/) | Two small maps, their hashes, the change between them written by hand step by step and as upstream makes it, padding, a real sx1 signature, 17 bodies that must be refused, and `map_hash` in a sync request with the report's hash beside it (03 §5.8) |
| — | [vectors/reldelta](vectors/reldelta/) | A `SSDELTA1` delta written by hand with every kind of step, one made by upstream, 17 that must be refused, and a well-formed one that makes another file (10 §4.4) |
| — | [vectors/pins](vectors/pins/) | The key pin of a peer (04 §10.2), the rule that leaves a peer out and **what a full store forgets (new)**; the JSON of `pins`, `key_changes`, `call_mapped_only`; and, each in a part of its own that a client without the feature skips, `exit_node_id` (exit nodes) and `commit`, `go` and the freshness rule of a manifest (updates) |
| — | [vectors/release](vectors/release/) | The signed v0.5.20 manifest and its two signatures (`10`) |

**Vectors: how to use them.** `expected-output.txt` in each directory is the vector: inputs,
intermediate values and results in hex, readable with this contract alone. The Go program beside
it is what printed it. It is standard library only apart from the upstream packages it checks
itself against, so it **can't be run without an upstream checkout** (`go run .` with `go.mod`'s
`replace` pointing at one, Go 1.27.5): a reader who has only this contract compares with the text
file, and may read the program as one more statement of the rules. In the sections of a file headed
"against …", and in the line `ALL CROSS-CHECKS PASSED`, the program reports checks it made
against upstream's code; there is nothing in them to reproduce.

Each was run for this contract against an export of tag `v0.5.20` (`git archive v0.5.20`, outside the
upstream checkout) on darwin/arm64, and prints its `expected-output.txt` byte for byte (keyx
and sealed bind UDP ports on 127.0.0.1).

- **`suite`, `keyx`, `sealed`, `relayproto`, `compact`, `mapdelta` and `reldelta` did not change**: run against
  v0.5.20 each prints the v0.5.19 file byte for byte (50, 136, 105, 73, 161, 64 and 56 lines). The generators differ
  from v0.5.19's in comments only. (The report in `mapdelta` goes on naming `v0.5.19` as its `client_version`: it
  is an example, and its hashes stay comparable.)
- **`pins`: changed.** New is a part on a full store, four cases with a store of 4096 pins: which pin makes room, that
  one of a peer in the same map never does, and who is taken without a pin. The generator works them out with its own
  implementation, since upstream's store is not exported; upstream's `pinStore` was given the same four cases in a
  test at the tag, and left out, forgot and pinned the same ids. The other parts have the values of this release (version,
  commit, times).
- `release`: **changed**, as with every release: the v0.5.20 manifest (606 bytes) and its two
  signatures, byte for byte as `scripts/publish.sh v0.5.20` signed them (10 §3). Checked with
  `release.Verify` and the compiled-in keys of the tag: the bundle verifies, the three binaries it
  names have its hashes and sizes, and each of the 31,832 single-bit flips of the manifest or either
  signature is rejected. The release keys have not changed: the manifests of v0.5.16 to v0.5.19 in the
  earlier contracts still verify under them. A node that was offered the v0.5.20 manifest refuses the four older
  ones as older (10 §3.2).

There is no vector for the gate assertion (11 §5.2): its bytes are given in the chapter, and
the signature is plain Ed25519 over context ‖ payload. The list of top-level domain names that
new node names are checked against is not reproduced either, because its licence isn't upstream's to
pass on; 00 §5.7 says which published version it is, where that comes from, how many names it has and
the SHA-256 of the list in a form anybody can make from it.

## 3. What to read to build one component

All: **00, 01, 06 §2** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03 (§5.8: maps as changes, optional), 04 §3–§14 (§10.2: key pins), 05 (§9.1: the guard), 06 (§6.4, §7.11, §7.12: optional), 07 (node side; §3.16: optional), 09 §4–6, 10 §1–4 & §6 (§4.4: optional), 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps); 05 §12 (exit nodes, optional) |
| **Coordinator** (`master`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (which peers get an exchange) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |
| **Gate** (`midway`) | 11, 03 (as a node), 12 §12.2 (gate socket) | 01 §8 (route key) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real upstream behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`, `docs/deploy-next.md`) differ from what the code
does; this contract follows the code. In v0.5.20 upstream corrected its documents in most of the points
these sections used to list; what is left there are the differences that remain.

**A client built from the v0.5.19 contract** finds what it has to look at in §4.4: one item, if it bounds the
number of keys it remembers. A client author who wants to know what may be left out reads 00 §9.4.

## 4. Changes since v0.5.19

### 4.1 The changes

| Commit | Component | Change | Where |
|---|---|---|---|
| `963d225` | Client † | **A full store of pinned keys never forgets a peer of the map being taken.** Before, with 4096 ids remembered, a peer that had been away for more than 90 days could lose its pin to a new id in the same map that brought it back, and was then taken with whatever keys that map showed | 04 §10.2; 03 §5.1 |
| `d946764` | Client † | `subspace status` names the peers left out for changed keys on a terminal too, not in its piped form and `--json` only | 12 §12.1.5 |
| `4ba743a` | Client | On a terminal, a first enrollment, `subspace` without a command, `subspace version` and `subspace down` show the mascot. A pipe or a file never gets it | 12 §12.1.18, §12.1.5 |
| `cadd223` | Coordinator | The sign-in pages show the logo and have an icon: three more files under `/static/`, type `image/svg+xml`. Title and header no longer say `hyperspace` | 02 §8.2 |
| `ff9f1b8` | Documents, `master`, `midway` | `docs/spec.md`, `docs/relay.md` and `docs/operations.md` say what the code does in some twenty places where they had said something else. Three texts of the programs with them: the `init` command that `master install` prints has all the flags `init` requires, a page names `master relay set`, and the help of midway's `-max-header-bytes` says that over HTTP/2 the connection mostly closes | 00 §10 and the "Docs vs code" section of each chapter; 12 §12.3.5, §12.6.5; 11 §7.2 |
| `232592f`, `41b892d`, `6e1fb4a` | Documents | A security policy, a contributing guide, notices for the test vectors of others, the logo and mascot with their terms, a new README | — |

† security-relevant.

Not changed since v0.5.19: everything else. `core/` has no changed Go file (so the suite, keyx, `relayproto`,
`api`, the map changes and the release format are the same code), nor have `relay/`, `client/pq`, `client/relaynet`,
`midway/gate`, `master/coord`, `master/db` and `scripts/`.

### 4.2 Security-relevant changes

**Client** (including clients built elsewhere from this contract). A client that bounds how many peers' keys it
remembers MUST NOT, while it takes a map, forget the keys of a node id that is in that map (04 §10.2). A client
SHOULD name the peers it left out wherever it shows its state (12 §12.1.5).

Nothing for the coordinator, the relay or the gate.

### 4.3 Mixed deployments (v0.5.16 to v0.5.20)

**v0.5.20 beside v0.5.19: no difference**, in any pair of components and in either direction. **v0.5.20 beside v0.5.16,
v0.5.17 or v0.5.18: what v0.5.19 does beside them**, which is in the chapters (00 §9.3, §9.4; 03 §5.1.3; 06 §7.11,
§7.12, §10; 07 §13; 08 §10; 10 §6.3; 11 §9.4) and in one table in the [v0.5.19 README](../v0.5.19/README.md), §4.3 there.

- **What `v0.5.20` as `client_version` changes: nothing beyond `v0.5.19`** (00 §9.2).
- **Going back** to v0.5.19 needs nothing: state file, store, backup and release directory have the same form
  (12 §12.5, 13 §13.5).
- **Updates.** `v0.5.20` orders above `v0.5.19` and its later builds (`v0.5.19-N-g…`), so `subspace update` installs
  it and keeps state and enrollment. A client of v0.5.19 asks for a delta and gets one of 142 to 312 kB where the
  coordinator has made it; older ones download the whole file (10 §5.4, §6.3).

### 4.4 What an implementation built from the v0.5.19 contract must change

**Client.** To keep exchanging traffic with v0.5.20 components: **nothing**.

| # | Requirement | Level | Where |
|---|---|---|---|
| 1 | **A bounded store of pinned keys.** When it is full, choose what to forget among the ids that are **not** in the map being taken; if none of those is old enough, take the new peer without pinning it. The advice of the v0.5.19 contract, to go through the map's known peers first, is not enough (§4.5). A client that never forgets a pin has nothing to do | MUST (if it bounds the store) | 04 §10.2; vectors/pins |
| 2 | Report `v0.5.20` as `client_version` once it is what this contract describes, by the rule of 00 §9.2. Nothing depends on it: a client that goes on reporting `v0.5.19` is treated the same | MAY | 00 §9.2 |
| 3 | A program that runs `subspace version`, `up` or `down` on a pseudo-terminal and reads the output: be ready for lines before the one it looks for; or use a pipe | MUST (if it does that) | 12 §12.1.18 |

**Coordinator, relay, gate.** Nothing. A coordinator with pages of its own uses its own logo or none: upstream's logo and
mascot are not under the license of its code.

### 4.5 Corrections to the v0.5.19 text

| # | What the v0.5.19 text said | Now | Where |
|---|---|---|---|
| 1 | 04 §10.2: a client SHOULD go through the known peers of a map before the unknown ones, "so that the pin it forgets is never that of a peer of the same map" | That order alone doesn't do it: a peer that is left out keeps the old time in its pin, and a new id of the same map can still take its place. The rule is on the choice itself: no id of the map at hand | 04 §10.2 |
| 2 | The "Docs vs code" sections of 00, 01, 02, 03, 06, 08, 11, 12 and 13 listed differences that upstream has now removed from its documents | Dropped, with a line that says which | those sections |

## 5. Interop hazards worth knowing first

Nothing new in v0.5.20. Items 1–13 of the [v0.5.19 README](../v0.5.19/README.md) (§5 there) still hold, with those
of the earlier contracts that it names. The one most easily overlooked: **listing a capability is a promise with
immediate effect** (item 1 there; 06 §7.11).

## 6. Scope limits

- v0.5.14 and earlier (the old network) are not specified here; see the v0.6.0-next README
  §4.3 for what fails against them, and [`../v0.5.12/`](../v0.5.12/) and earlier for their own
  contracts.
- `midway` itself is described only as far as client and coordinator must serve it, plus its
  request handling where it affects them (11).
- The web UI's HTML/CSS, the styled terminal output and the mascot are informative; the web routes,
  cookies and WebAuthn ceremonies are normative (02 §8).
- The live network was not contacted for this contract: the release vector is the publisher's signed
  release directory, and what a master serves once v0.5.20 is published follows from the code
  (10 §4.3). No mixed pair of versions was run as programs; what §4.3 says of v0.5.19 beside v0.5.20 follows from the
  difference between the two commits, which was read in full.
- The vectors and the release checks were run against an export of the tag on darwin/arm64 only,
  with Go 1.27.5.
- Example addresses in maps, filter vectors and SSH examples are private ranges taken from
  upstream tests (`10.96.0.0/12` and its subnets) or documentation ranges; they do not
  describe any deployment. The deployment scripts are described only as far as earlier
  contracts did; account, instance and bucket names are not part of this contract.
- **Citations.** The citations of the v0.5.19 contract (about 3,660 different ones) were carried to `v0.5.20` by git's
  diff hunks (`git diff -U0`), and for each the text of the cited lines at the two commits was compared: all but 32
  are byte-identical. Those 32 were read again and corrected, or went with the note they belonged to. Every range cited in
  the chapters now (3,651 different ones) lies within its file at `6e1fb4a`. Citations of lines this release did not
  change were not read again.
