<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.19 — interface contract

This directory specifies every externally observable interface of subspace as of upstream tag
**`v0.5.19`** (commit `90cb22d` on branch `main`): wire formats, HTTP APIs, cryptographic
protocols, certificate profiles, timers, local interfaces and the behavior each component must
exhibit so that an independently built client, coordinator (`master`), relay or gate (`midway`)
interoperates with the real v0.5.19 implementations of the others.

v0.5.19 is the fifth release of the redesigned network (tags `v0.5.15` … `v0.5.19`). It is 112
commits after v0.5.18, whose contract, [`../v0.5.18/`](../v0.5.18/README.md), lists what changed
before. This one is a later state of the same network: §4 lists what changed since v0.5.18 and
nothing older. The commits come in three groups that upstream calls "round 12": security fixes,
less traffic (network maps and updates sent as changes, shorter relay frames, a key exchange
that needs the relay less often), and speed (UDP datagrams read and written several at a time,
faster ciphers, a coordinator that does less per change).

**No wire format was removed or changed, and everything new is optional.** v0.5.19 adds five
things to the wire: network maps sent as changes (`map-delta`), key-exchange fragments sealed for
the peer (`pq-sealed-frames`), the key exchange on WireGuard's own direct path (`pq-wg-port`),
a compact form of the relay's deliveries (`compact-deliver`), and client updates sent as deltas
(header `Subspace-Delta-From`). Each is used only toward a party that named it; none is inferred
from a version. A client that has none of them and doesn't name them works with every v0.5.19
component as it did with v0.5.18; what such a client must still do is in 00 §9.4. Every mix of
v0.5.16, v0.5.17, v0.5.18 and v0.5.19 components works (§4.3).

**Version names.** As in the earlier contracts: "v0.5.14 and earlier" (or "the old network")
means the design that tags up to `v0.5.14` carry; there is **no compatibility** with it in either
direction. The contract named v0.6.0-next is older than v0.5.16 despite its number. Text carried
from the contracts of v0.5.16 to v0.5.18 that names one of those releases as the one that brought
something in, with nothing said of a later change, describes v0.5.19 as well.

## 1. Release identity

| Item | Value |
|---|---|
| Contract name | `v0.5.19` |
| Upstream commit | `90cb22d` (`90cb22db568b2434b0d4d1333afa15c629f86584`), tag `v0.5.19` (an **annotated** tag, 2026-12-22T10:24:13Z, "batched UDP, maps and updates as changes, key exchange off the relay, round-12 fixes"), on branch `main` |
| Ancestry | `531a0a2` (tag `v0.5.18`) → 112 commits → `90cb22d` (tag `v0.5.19`): 98 changes and **14 merges**. In first-parent order: `9463373`, `ccdb1dd` (the container build); the merges of the topic branches listed below; and between and after them the single commits `5ec04a9`, `88c3195`, `3425312`, `7c77318`, `c7071bc`, `1b97ad9`, `90cb22d` |
| Version string | **`v0.5.19`**, a release `vX.Y.Z` (see `00` §9.2, `10` §3.1). Builds of other commits made by `scripts/deploy-next.sh` link `git describe --tags --always --dirty` into `core.Version` (`v0.5.19-N-g<hash>`, `-dirty` if built from a modified tree; before the tag was made the same commits described themselves as `v0.5.18-N-g<hash>`); the version gates place such a build at its release |
| Toolchain | **Go 1.27.5**, as for v0.5.18, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.19"`; everything is built twice and the two builds must be the same (10 §7.1) |
| Build image | **New.** Release and deployment builds run in a container: `scripts/release-docker.sh` makes the image from `deploy/build/Dockerfile`, on `busybox:1.36.1-musl` pinned by digest (`sha256:3c6ae8008e2c2eedd141725c30b20d9c36b026eb796688f88205845ef17aa213`) with the go.dev Go 1.27.5 archive for the machine's architecture, checked by hash (linux/amd64 `174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91`, linux/arm64 `6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb`). `SUBSPACE_RELEASE_BUILD=native` builds without it. The bytes of a binary depend on neither (10 §7.1) |
| Signed release | **yes**: manifest `version` `v0.5.19`, `sequence` 1797935866, created `2026-12-22T10:37:46Z`, expires `2027-06-20T10:37:46Z`, `commit` `90cb22db568b2434b0d4d1333afa15c629f86584` and `go` `go1.27.5`, with `subspace` for darwin/arm64, linux/amd64 and linux/arm64 (`10` §1.2, §7.2; [`vectors/release/`](vectors/release/)). `master`, `relay` and `midway` are not in the manifest, and there is **no Windows build** in it |

The topic branches, in the order they were merged:

| Merge | Branch | Its commits |
|---|---|---|
| `2c1cf83` | `r12/sec-1-relay-gate` | `3432b49` `0bf345e` `2e05ccd` `f038e4c` `0cf5a03` `f1e046f` |
| `9d146ec` | `r12/sec-2-client-host` | `746a462` |
| `84d4fc8` | `r12/sec-3-master-identity` | `94b7afd` `881343a` `06bdb6a` `e3e6620` `0c1f478` `0396576` `61c62f9` |
| `eb2143e` | `r12/sec-4-protocols-parsers` | `38d1633` `948eb01` `d35de45` `5394472` `8911b7f` `212f7f3` `ee9de79` |
| `4050bc9` | `r12/sec-5-supply-deploy` | `e616ca6` `1f76ab2` `cf12c0f` `f165538` `5f4a523` |
| `9567a1b` | `r12/cost-2-map-content` | `a67defe` `8648e5e` `c038118` `4f9718e` `952a056` `2440736` `6ff6309` `36a0592` `ee52f93` `f0d1d6a` |
| `146c3b5` | `r12/cost-3-relay-bytes` | `c12202f` `57fb9ae` `d6d60cf` `3808ef0` `b505d10` `ab217dc` `820c98d` |
| `9260bd3` | `r12/cost-4-paths-chatter` | `a9ddf13` `f649503` `d58c245` `4b2840b` `4537576` `006b45f` `63cb1d9` `6a44dd1` |
| `48f0c77` | `r12/cost-5-gate-web-release` | `8b468b9` `31d81f9` `ecad05a` `64a48be` `3559add` `251f0db` `33d640e` `12cd496` |
| `fb282a3` | `r12/perf-2-crypto` | `9c1ff01` `5b03390` `be56bb5` `891010c` `df93b23` |
| `3d7b323` | `r12/perf-4-master-view` | `871d753` `21e126c` `82d1d55` `00c6e51` `0b07bdc` `ea67a64` |
| `60c623e` | `r12/perf-3-per-packet` | `4bcad07` `9165b1f` `1bfdd27` |
| `e4f8da8` | `r12/perf-5-client-daemon` | `f717bc4` `96c9aff` `7109b05` `03f8f04` `fdbcfe5` `92bf174` `8a00a07` `3885f43` |
| `792a4e4` | `r12/perf-1-udp-io` | `8e8a4ec` `a05d8a5` `0c9c219` `abb245b` `438cc5c` `90a6fd1` `b1552e6` `d6601f5` |

Reference hashes. The nine binaries were rebuilt for this contract from `git archive v0.5.19`,
outside a repository (`-buildvcs=false`), natively, with the flags above and the go.dev Go 1.27.5 on
darwin/arm64 (the Linux targets cross-compiled). All nine **equal** the `SHA256SUMS` of the
publisher's own build, which was made in the container, and the three `subspace` hashes **equal**
those of the signed manifest: the release is reproducible from the commit and toolchain the
manifest names, in the image or without it. The live network was not queried.

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `dd9621b9e25d8205beed2bfed52924ec68a10688557c979558a4f192e6b4a68a` |
| `subspace` | linux/amd64 | `cc633a86cb036b2bbb52ca2dc458a1d7245296ebde3591ab1c28a9ce7d52ed85` |
| `subspace` | linux/arm64 | `cad3cdd65950f9c7210e08356dc414af61d73670396a60d2a819b58255a9e148` |
| `master` | linux/amd64 | `862a86e426f29b930a582ba5cd5b1edef1e3803148ae396454e47fb6437ce6b6` |
| `master` | linux/arm64 | `0dcdfcf12b50529dcd25dace3d727fbc48b6476bb6480f2f112f528fdd2b908f` |
| `relay` | linux/amd64 | `33c8fce35f400772b000400fa3a6bb6c802a8a9c7b3c0434260c5e2032db99f7` |
| `relay` | linux/arm64 | `998c2bc7e9ee52d44be214788c7141beb1d3e975fc91d9cd94c8c385aeecfb15` |
| `midway` | linux/amd64 | `24d4087c5643b3ed126aba2f6dc65155b0b189d3f4a3418b06595404c024ea0f` |
| `midway` | linux/arm64 | `98a4aff4ab4fc0a5e7cff4d67562cd3c5148c72c490f40ecceb4c0d077ffac78` |

## 2. Documents

| # | Document | Contents |
|---|---|---|
| 00 | [Overview](00-overview.md) | Architecture, trust model, key inventory, naming and reserved names (with where to get the list of top-level domains, §5.7), identifiers, wire encoding conventions, HTTP conventions, capabilities, peer caps and version gates (§9.2), **the five optional things of v0.5.19 in one table, and what a client without them owes (§9.4)** |
| 01 | [PKI](01-pki.md) | CA hierarchy, certificate profiles, every TLS connection and its SNI, coordinator fingerprint over the sx1 identity key, revocation, non-X.509 keys and their signing contexts, key sealing |
| 02 | [Enrollment and web](02-enrollment-and-web.md) | Device-code enrollment, WebAuthn relying party, bound ceremonies and what an approver is asked again at the commit (§6.11), sessions, registration links, rate limits (incl. the one on names, §7.6 (e)), full web HTTP surface |
| 03 | [Node API](03-node-api.md) | Every node-facing `/api/v1` endpoint, connection pools, SNI, rate limits, sync long-poll and capabilities, **a map as changes (§5.8), compressed answers (§5.9)**, renewal, service certificates, client sync loop |
| 04 | [Network map and policy](04-netmap-and-policy.md) | How the master builds each node's map (roles, exit nodes, `caps`, names a record's short name holds, which reported endpoints are passed on); the map signature and how a client accepts a map, the keys pinned by node id (§10.2); mesh ranges, peers, packet filter, mesh DNS |
| 05 | [Datapath](05-datapath.md) | WireGuard conformance, handshake budgets, interface, ports, several datagrams at a time (§4.3), peers, roaming, PSK installation, kernel vs userspace, **guards (§9.1: before the host's own NAT)**, unreachable routes, sleep and network changes, exit nodes (§12) |
| 06 | [Crypto suite and keyx](06-suite-and-keyx.md) | The sx1 suite; the keyx PSK exchange (types `0x11`–`0x14`, InitAuth, "SQ" framing in the clear and **sealed (§6.4)**, engine timers and budgets, **sealed exchanges (§7.11), WireGuard's path (§7.12), all of it together (§7.13)**); test vectors |
| 07 | [Relay protocol](07-relay-protocol.md) | `relayproto` v2 frames and MACs, **the compact Deliver (§3.16)**, bindings, punch probes, node↔relay TLS and UDP, tickets, caps, one Status per burst (§7), client path selection |
| 08 | [Relay ↔ coordinator](08-relay-coordinator.md) | Relay tranche and enrollment, `/api/v1/relay/sync`, ticket key and rotation, ticket bundles, denylist, relay state and CLI |
| 09 | [SSH](09-ssh.md) | SSH CAs, certificate profiles, forwarding policy, superadmin access, touch approval, managed and system sshd, `subspace ssh` |
| 10 | [Release and update](10-release-and-update.md) | Signed manifest, release keys (unchanged), version ordering, freshness, update endpoints and flow, **release deltas (§4.4, §5.4)**, the build in a container, what the publisher checks in a manifest (§7.3) |
| 11 | [midway](11-midway.md) | Gate config and long-poll, gate-only socket, assertions, `/midway/authorize`, the daemon `gate` call, midway's request handling **and its limits (§7.2)**, coordinator ↔ gate compatibility |
| 12 | [Local interfaces](12-local-interfaces.md) | CLIs of `subspace`, `master`, `relay` and `midway`, daemon control socket, `Status` (with `pq_path`, §12.2.5), state files, service units, environment variables |
| 13 | [Coordinator internals](13-coordinator-internals.md) | Data model, store and journal, `master init`, admin commands (incl. `policy set -moved`), KEK, TLS and ACME, background jobs, IP allocation |
| — | [vectors/suite](vectors/suite/) | Independent sx1 implementation: hash, KDF, KEM combiner known answer, hybrid signature verification (positive and negative), a signed network map and the coordinator fingerprint; checked against upstream (06 §9.1) |
| — | [vectors/keyx](vectors/keyx/) | Independent keyx implementation: a fully deterministic exchange in both forms, all intermediate values, InitAuth, the frames in the clear at both cuts; checked against upstream both ways and against a live responder and initiator (06 §9.2) |
| — | [vectors/sealed](vectors/sealed/) | **New.** Sealed key-exchange frames (06 §6.4): the keys of a pair, a long message in both cuts and a short one, frame by frame, 15 frames that must be refused, each with its reason; live checks as responder, as initiator, and on WireGuard's path with each frame carried in a compact Deliver (06 §9.3) |
| — | [vectors/relayproto](vectors/relayproto/) | Independent builder for every `relayproto` v2 frame with the magic, the punch key, the call keys and tags, checked against upstream (07 §16) |
| — | [vectors/compact](vectors/compact/) | **New.** Compact Delivers (07 §3.16) over UDP and on the stream, 13 of them with a full round trip, one that is longer than it needs to be, the rule for the 24-bit counter, 16 frames that must be refused (07 §16) |
| — | [vectors/mapdelta](vectors/mapdelta/) | **New.** Two small maps, their hashes, the change between them written by hand step by step and as upstream makes it, padding, a real sx1 signature, 17 bodies that must be refused, and `map_hash` in a sync request with the report's hash beside it (03 §5.8) |
| — | [vectors/reldelta](vectors/reldelta/) | **New.** A `SSDELTA1` delta written by hand with every kind of step, one made by upstream, 17 that must be refused, and a well-formed one that makes another file (10 §4.4) |
| — | [vectors/pins](vectors/pins/) | The key pin of a peer (04 §10.2) and the rule that leaves a peer out; the JSON of `pins`, `key_changes`, `call_mapped_only`; and, each in a part of its own that a client without the feature skips, `exit_node_id` (exit nodes) and `commit`, `go` and the freshness rule of a manifest (updates) |
| — | [vectors/release](vectors/release/) | The signed v0.5.19 manifest and its two signatures (`10`) |

**Vectors: how to use them.** `expected-output.txt` in each directory is the vector: inputs,
intermediate values and results in hex, readable with this contract alone. The Go program beside
it is what printed it. It is standard library only apart from the upstream packages it checks
itself against, so it **can't be run without an upstream checkout** (`go run .` with `go.mod`'s
`replace` pointing at one, Go 1.27.5): a reader who has only this contract compares with the text
file, and may read the program as one more statement of the rules. In the sections of a file headed
"against …", and in the line `ALL CROSS-CHECKS PASSED`, the program reports checks it made
against upstream's code; there is nothing in them to reproduce.

Each was run for this contract against an export of tag `v0.5.19` (`git archive v0.5.19`, outside the
upstream checkout) on darwin/arm64, and prints its `expected-output.txt` byte for byte (keyx
and sealed bind UDP ports on 127.0.0.1).

- **`suite`, `keyx` and `relayproto` did not change**: run against v0.5.19 each prints the v0.5.18
  file byte for byte (50, 136 and 73 lines). No frame, message, key schedule or check they exercise
  changed in this release; the generators differ from v0.5.18's in comments only.
- **`pins`** says the same as before with the values of this release (version, commit, times, the
  capabilities a v0.5.19 client lists), and is divided into parts, so that a client without exit
  nodes or without updates of its own can leave those out.
- **`sealed`, `compact`, `mapdelta` and `reldelta` are new**, one for each new format. Each builds
  its frames or files with an implementation of its own made from the text, and has upstream's code
  take them and make its own. Two of them hold a value that is not made anew at each run, because
  making it is not deterministic across runs or toolchains: the map's signature
  (`map2.sig.hex`; `go run . -fixtures` signs again) and one delta made by upstream.
- `release`: **changed**, as with every release: the v0.5.19 manifest (606 bytes) and its two
  signatures, byte for byte as `scripts/publish.sh v0.5.19` signed them (10 §3). Checked with
  `release.Verify` and the compiled-in keys of the tag: the bundle verifies, the three binaries it
  names have its hashes and sizes, and each of the 31,832 single-bit flips of the manifest or either
  signature is rejected (4,848 in the manifest, 512 in the Ed25519 signature, 26,472 in the ML-DSA
  signature). The release keys have not changed: the manifests of v0.5.16, v0.5.17 and v0.5.18 in the
  earlier contracts still verify under them, and v0.5.18's code verifies this one. A node that was
  offered the v0.5.19 manifest refuses the three older ones as older (10 §3.2).

There is no vector for the gate assertion (11 §5.2): its bytes are given in the chapter, and
the signature is plain Ed25519 over context ‖ payload. The list of top-level domain names that
new node names are checked against is not reproduced either, because its licence isn't upstream's to
pass on; 00 §5.7 says which published version it is, where that comes from, how many names it has and
the SHA-256 of the list in a form anybody can make from it.

## 3. What to read to build one component

All: **00, 01, 06 §2** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03 (§5.8: maps as changes, optional), 04 §3–§14 (§10.2: key pins), 05 (**§9.1: the guard**), 06 (§6.4, §7.11, §7.12: optional), 07 (node side; §3.16: optional), 09 §4–6, 10 §1–4 & §6 (§4.4: optional), 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps); 05 §12 (exit nodes, optional) |
| **Coordinator** (`master`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (which peers get an exchange) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |
| **Gate** (`midway`) | 11, 03 (as a node), 12 §12.2 (gate socket) | 01 §8 (route key) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real upstream behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`, `docs/deploy-next.md`) differ from what the code
does; this contract follows the code. Between v0.5.18 and v0.5.19 upstream changed its documents
with the code; each chapter's "Docs vs code" section has a v0.5.19 entry that says what the new
text states, where it agrees and what it leaves out, and 00 §10 has the overview.

**A client built from the v0.5.18 contract** finds everything it has to change in §4.4, with
the chapter section that specifies each item. A client author who wants to know first what may be
left out reads 00 §9.4.

## 4. Changes since v0.5.18

Upstream `v0.5.18..v0.5.19` is 112 commits: 98 changes and 14 merges (§1). They touch 245 files,
115 of them tests, and remove none. New packages: `core/delta` (the changes of a map),
`core/udpio` (several datagrams at a time). Every commit that isn't a merge is in the table below.
"Where" names the chapter section that specifies the change. Rows marked † are security-relevant
(§4.2). A change that is not observable by another component or by a user of the CLIs is marked
*internal*.

### 4.1 The changes

**Wire and file formats (each optional, used only toward a party that named it)**

| Commit | Component | Change | Where |
|---|---|---|---|
| `8648e5e`, `c038118`, `a67defe`, `4f9718e`, `6ff6309`, `ee52f93` | Coordinator, client | **A map as what changed in it** (`map-delta`). The client names the map it holds by hash (`map_hash`); a coordinator that still has it may answer with the change, the new map's hash and signature and 0 to 255 zero bytes, media type `application/vnd.subspace.map-delta`. What a node says it holds (`map_hash`, or a `known_version` other than 0) also tells the coordinator which KEM keys it has, so that a restarted coordinator sends most of them by hash, to older clients too | 03 §5.1, §5.1.3, §5.3–§5.8, §6; 00 §8.4, §9.2; 01 §8.1; 04 §10; 13 §13.9 |
| `2440736` | Coordinator † | **Large plain answers are gzip-encoded** for a caller that accepts it: whole maps, gate and relay configurations, from 1 KiB on, with a header comment of random length. An answer that carries a secret never is | 03 §5.9; 08 §4.3; 11 §2; 02 §3.8; 09 §4 |
| `948eb01`, `d35de45` | Client †, coordinator † | **Sealed key-exchange fragments** (`pq-sealed-frames`): frame version 2 of "SQ", each fragment encrypted and authenticated with keys of the pair. To a peer whose map entry lists the capability a node starts sealed, always; answers go as the message they answer came. An InitAuth of any other length than 3486 bytes is dropped before a MAC is computed | 06 §6.4, §7.5, §7.11; 00 §4, §9.2; 01 §8.5; 03 §5.1.1–§5.3; 04 §5.5, §12.2; 05 §4.2 |
| `a9ddf13`, `f649503`, `d58c245`, `4b2840b`, `006b45f` | Client, coordinator | **The key exchange on WireGuard's direct path** (`pq-wg-port`): the same frames from WireGuard's port to WireGuard's port, where the exchange's own port is shut. `status --json` says in `pq_path` which way the last exchange was finished | 06 §7.12; 00 §2.2, §9.2; 03 §5.1.1–§5.3; 04 §5.5, §12.2; 05 §4.1, §4.2; 07 §3.1, §11.6; 12 §12.2.5 |
| `c12202f`, `57fb9ae`, `d6d60cf` | Relay, client | **Compact Deliver** (`compact-deliver`): what a relay delivers is 39 to 51 bytes shorter over UDP; the sender's key is no longer in the clear on that hop | 07 §3.16, §5.6, §8.2; 00 §9.2; 01 §8.2; 05 §4.2; 08 §4.1, §6.2, §9.2 |
| `8b468b9`, `31d81f9`, `3559add`, `ecad05a`, `33d640e` | Coordinator, client | **An update as a delta** (`Subspace-Delta-From`, format `SSDELTA1`) from the binary the node runs. The coordinator keeps **four** releases (three before) and makes the deltas to the one on offer. A delta that fails costs one more request, for the whole file | 10 §4.2, §4.4, §5.1, §5.4, §6.1, §6.2; 00 §8.3; 12 §12.1.10, §12.2.6, §12.5.3; 13 §13.6.9, §13.9 |

**Client**

| Commit | Component | Change | Where |
|---|---|---|---|
| `746a462`, `7c77318` | Client † (Linux) | **The mesh address is guarded before the host's own NAT**: a chain at prerouting priority −450 looks at the destination a packet arrived with. The host's own bridges (set `hostbridges`, followed as they change) are let through there, but not to the host's own services | 05 §9, §9.1; 04 §13.1, §13.3 |
| `7109b05`, `fdbcfe5` | Client | The datapath says when the guard is lost or back, and the managed sshd follows at once; on macOS, while the pf anchor can't be put in place, the kernel's own switches are read every 5 s | 05 §9.1; 09 §5.1; 12 §12.1.9 |
| `f717bc4`, `96c9aff`, `92bf174`, `3885f43` | Client (Linux) | The packet filter's tables are looked at when the kernel announces a change, and every 30 s; the look every 3 s is left for a host where the announcements can't be had | 05 §9, §12.2, §12.3; 04 §13.3 |
| `8e8a4ec`, `a05d8a5`, `0c9c219`, `438cc5c`, `90a6fd1`, `b1552e6`, `d6601f5` | Client, relay (Linux) | **UDP datagrams are read and written several at a time.** What is on the wire doesn't change, beyond arriving in bursts. `SUBSPACE_UDP_BATCH=false` turns it off | 05 §4.3; 04 §13.2; 07 §8.5, §11.3; 08 §9; 12 §12.1.2, §12.4.2 |
| `63cb1d9`, `1b97ad9` | Client | Copies of a response are checked in turn, and one that comes late by a direct way teaches that way; so a pair whose relay is the faster way still finds the direct one | 06 §7.4, §7.8 |
| `38d1633` | Client † | DNS names are read and compared as bytes: only `A`–`Z` are folded, every other byte stands for itself. A compression pointer in a question is malformed | 04 §14.1 |
| `03f8f04`, `8a00a07` | Client | *Internal* (macOS): the new `state.json` is put in order before the rename by a write barrier, and the drive's cache is emptied once and not twice; what a crash can leave is the same | 12 §12.5.1 |

**Coordinator**

| Commit | Component | Change | Where |
|---|---|---|---|
| `94b7afd` | Coordinator † | **A new node name can't be one that would answer for the short name of an operator's DNS record** (a record whose only target isn't that node). `dns set`, `dns add`, `dns remove` and `master status` name the nodes that do already; relays are exempt | 00 §5.2, §5.7; 01 §3.4, §7.1; 02 §5.3, §7.8; 03 §12.2; 04 §5.1, §7.7; 08 §2.2, §3.4; 12 §12.3.6; 13 §13.2.8, §13.2.16, §13.6.1, §13.6.11 |
| `06bdb6a` | Coordinator † | A user may ask for 20 names on the account page, then for one more every 5 minutes; then 429 without `Retry-After` | 02 §7.6 (e), §7.8; 00 §5.7; 03 §3.1; 13 §13.6.4, §13.9 |
| `0c1f478` | Coordinator † | **The approver and the key that touched are asked for again in the commit** that an approval leads to; if one no longer counts: 403 `sign-in failed`, and nothing is done | 02 §6.11, §5.2, §7.2, §7.7, §7.8; 08 §2.2; 13 §13.3.2 |
| `881343a` | Coordinator † | A refused SSH certificate names its reason only for a node the asking node can reach; else 403 `no node "<target>" that this node can reach` | 09 §4.1 |
| `e3e6620`, `0396576` | Coordinator † | **`policy set` refuses a node name that has passed to another node** since the policy in force was set, unless told `-moved`, and lists the nodes a policy newly reaches by name. What `policy show` prints can be set again as it is. The policy row has a new optional field `node_names` | 13 §13.2.14, §13.6.6; 12 §12.3.6 |
| `00c6e51` | Coordinator | A commit has only those maps built that it can show in, and a view of the mesh takes over from the one before what still stands | 03 §5.4; 04 §7.6; 13 §13.9 |
| `21e126c`, `82d1d55`, `871d753`, `0b07bdc`, `ea67a64`, `88c3195`, `61c62f9` | Coordinator | *Internal*: rows kept in memory in decoded form, compiled policy ports, tests and benchmarks | 13 §13.3, §13.9; 04 §2.3 |

**Relay and gate**

| Commit | Component | Change | Where |
|---|---|---|---|
| `b505d10` | Relay | **One Status per refused burst**: a frame refused with the same code for the same destination as the session's last Status gets none within 250 ms of it, over UDP and the stream together | 07 §7; 08 §10.1 |
| `f165538` | Relay † | `relay install` gives the relay's user nothing outside the state directory, whatever is linked there | 08 §9; 12 §12.4.6 |
| `3432b49` | Gate † | **64 KiB of request headers** (`--max-header-bytes`; above it 431, or on HTTP/2 mostly a connection that closes) and **100 requests open per HTTP/2 connection** | 11 §7.2; 12 §12.6.5 |
| `2e05ccd` (comment: `f1e046f`) | Gate † | **A bound on what the gate holds in memory** for connections and requests (`--max-memory`): above it an HTTP/2 request or upload waits up to 10 s, and connections are closed: first all with nothing at an upstream, then those of the site that has the most | 11 §7.2 |
| `0cf5a03` | Gate | The default of `--max-conns` follows the memory bound (4096 at most) | 11 §7.2 |
| `0bf345e` | Gate † | A client or site at its share makes room with a connection that has nothing at an upstream, if none is idle | 11 §7.2 |
| `64a48be` (comment: `12cd496`) | Gate | `compress` covers WebAssembly, uncompressed fonts, icons, BMP and newline-delimited JSON as well | 11 §7 |

**Build, deployment, tests, documents**

| Commit | Component | Change | Where |
|---|---|---|---|
| `9463373`, `ccdb1dd` | Build † | Release and deployment builds run in a container by default, from an image whose base is pinned by digest and whose Go archive by hash; `SUBSPACE_RELEASE_BUILD=native` is the old way | 10 §7.1, §7.3, §7.4 |
| `e616ca6` | Build † | The build image is run by the id it was built with, on an export of the commit's own files; `SUBSPACE_RELEASE_CROSSCHECK` compares its build with a native one | 10 §7.1 |
| `1f76ab2` | Publishing † | `publish.sh` checks what the manifest says (version, commit, platforms, hashes and sizes of the files it has, and that its time is now) before the signatures are asked for, and has the text it checked signed, not a file | 10 §7.3 |
| `cf12c0f` | Deployment † | The deploy script builds one commit, read once, takes the install scripts from it and not from the disk, and runs only the system's own tools; it and `release-mfa.sh` refuse to run with exported shell functions | 10 §7.4 (informative) |
| `9c1ff01`, `5b03390`, `be56bb5`, `891010c`, `df93b23` | Shared code | *Internal*: ChaCha20 and Poly1305 in assembly (SSE2, NEON; build tag `purego` for the Go code), and what the message authentication codes allocate; same results | 05 §2 |
| `4bcad07`, `9165b1f`, `1bfdd27`, `abb245b` | Client, relay | *Internal*: less work per packet | 05 §2.1, §6; 07 §11.4 |
| `36a0592`, `820c98d`, `c7071bc`, `5ec04a9`, `5394472`, `8911b7f`, `212f7f3`, `ee9de79`, `f038e4c`, `251f0db` | Tests | New tests and fuzzers; the fuzz run takes longer | — |
| `3808ef0`, `ab217dc`, `952a056`, `4537576`, `6a44dd1`, `f0d1d6a`, `5f4a523`, `3425312`, `90cb22d` | Documents | Specification, relay design, operations, costs, AWS guards | 00 §10 |

Not changed since v0.5.18: every message and frame that existed (06 §3 and §6.1, 07 §3.1–§3.15, 08 §4,
09 §4, 11 §2 and §5), the sx1 suite and the keyx key schedule, the signed content of a map, the release
manifest and its keys, every existing field of every message, every timer of WireGuard and the
client (keepalives included, 05 §5.6, §8.1). The outputs of the three existing vector programs that make
frames are byte-identical (§2).

### 4.2 Security-relevant changes

**Client** (including clients built elsewhere from this contract)

1. On a host with a packet filter that translates addresses before local delivery (Linux): MUST drop
   what is sent to a mesh address from outside the tunnel **by the destination it arrived with**,
   before the host's own address translation can change it, and SHOULD let through only the host's
   own bridges there, and not to the host's own services (05 §9.1; 04 §13.1 rule 9). A guard that
   looks only at the final destination does not see a packet the host redirected.
2. If it lists `pq-sealed-frames`: MUST open sealed frames, and MUST start sealed with every peer whose
   map entry lists it, without a fallback to the clear when nothing comes back (06 §7.11). MUST go on
   accepting frames in the clear from every peer, and MUST put them together apart from sealed ones.
   MUST NOT list the capability before it can do this.
3. MUST bound the search for the sender of a sealed frame, and SHOULD try the peers it expects at the
   source address first (06 §6.4). MUST draw a new random message id for every send.
4. If it takes key-exchange frames at its WireGuard port: MUST take them only from the address that
   is the direct WireGuard path of exactly one current peer, and MUST NOT read that address as proof
   of who sent them (06 §7.12).
5. If it accepts a map as changes: MUST check the hash of the map the change is to and of the map it
   makes, then everything it checks of a whole map, the signature included, and MUST bound what the
   change can make (03 §5.8.3). If it accepts gzip: MUST bound the decoded size (03 §5.9).
6. If it updates by deltas: MUST check the result against the signed manifest like a download, and
   MUST read the delta with the bounds of 10 §4.4.2. A delta proves nothing.
7. If it answers DNS for the mesh: MUST compare names as bytes, folding `A`–`Z` only: any other byte
   stands for itself, and a name that has one is sorted (mesh domain, override, other) like any name
   (04 §14.1).
8. If it asks for `compact-deliver`: MUST work out counter and sender as 07 §3.16 says and check the
   MAC over both; MUST use one replay window for both forms.

**Coordinator**

9. MUST refuse a new node name that would answer for the short name of an operator's DNS record,
   unless the record leads to this node alone (00 §5.2; 04 §5.1), at enrollment and rename; relays are
   exempt. SHOULD tell the operator of nodes that do so already when a record is made.
10. MUST ask again, in the commit an approval leads to, whether the approver and the credential that
    touched still count, and MUST do nothing if not (02 §6.11).
11. MUST bound how many names a user can try (02 §7.6 (e), §7.8).
12. MUST NOT tell a node by a refused SSH certificate that a node it can't reach exists, nor why it
    would be refused there (09 §4.1).
13. Where operators write rules by node name: MUST refuse a policy that names a node whose name has
    passed to another node since the policy in force was set, unless its operator says that this is
    meant (13 §13.6.6).
14. MUST pass on `pq-sealed-frames` and `pq-wg-port` only on the word of the node itself, and MUST
    NOT infer them from a version (04 §5.5).
15. MUST NOT compress an answer that carries a secret beside content a caller can influence; SHOULD
    pad the lengths of compressed maps and of changes (03 §5.8.2, §5.9).
16. MUST send a delta for an update only after it has made the released file from it once (10 §5.4).

**Relay**

17. MUST grant `compact-deliver` only together with `bind-check` (07 §5.6). SHOULD send one Status
    per refused burst (07 §7). What installs a relay MUST NOT follow links out of the state
    directory when it hands that to the relay's user (08 §9).

**Gate**

18. SHOULD bound the headers of a request, the requests open on one HTTP/2 connection, the connections
    and the memory that all of them together can hold; and SHOULD make room first with connections
    that have nothing at an upstream, then with those of the site that has the most (11 §7.2).

**Whoever publishes releases**

19. SHOULD check, before signing, that the manifest names the version, the commit, the platforms, the
    hashes and the time of the build it is meant to be (10 §7.3), and SHOULD build in an environment
    whose parts are pinned by hash (10 §7.1).

### 4.3 Mixed deployments (v0.5.16 to v0.5.19)

Same network, same keys, same frames and messages as before. Each new thing is used only between two
parties that both have it, and nothing about it has to be switched on or off by hand. In the table
"older" is any of v0.5.16, v0.5.17 and v0.5.18; what differs between those three is in the README of
v0.5.18 (§4.3), and holds unchanged for v0.5.19 in the place of v0.5.18.

| Between | One side older | What happens |
|---|---|---|
| Client and coordinator: maps | client older | It names no map and gets whole maps. If its HTTP library accepts gzip and undoes it (Go's does, so every upstream client), they come compressed from 1 KiB on. After a restart of the coordinator a client that lists `kem-hash` gets most KEM keys by hash where they came in full before, and asks with `need_kem` if it lacks one, as it always had to (03 §5.1.3). Nothing in the client changes |
| | coordinator older | It ignores `map-delta` and `map_hash` and sends whole maps, uncompressed. A v0.5.19 client gets KEM keys in full again after a restart of that coordinator, as before |
| Client and client: key-exchange frames | either older | Its peers' maps don't list `pq-sealed-frames` for it; the pair's frames go in the clear in both directions. The v0.5.19 end opens what comes sealed and answers in kind, the older one is never sent any |
| | coordinator older | It passes neither capability on: every pair in the clear, by the exchange's own ports and the relay. Two v0.5.19 clients then behave like two of v0.5.18 |
| Client and client: WireGuard's path | either older | The older one is sent no key-exchange frame at its WireGuard port, and starts none there. Such a pair whose exchange ports are shut uses the relay for the exchange, as before |
| | one on the kernel datapath | The same: it doesn't list `pq-wg-port` |
| Client and relay | relay older | The capability is not granted; full Delivers |
| | client older | It doesn't ask; full Delivers. It may see **fewer Status frames** than frames it sent that were refused: that was never promised otherwise, and no upstream client counts them (07 §7) |
| Sender and receiver through a v0.5.19 relay | sender older | Nothing: the form of a delivery is between the relay and the receiver. A receiver that agreed on it gets compact Delivers from every sender |
| Client and coordinator: updates | coordinator older | It ignores `Subspace-Delta-From` and sends the whole file |
| | client older | It never asks for a delta and gets the whole file, gzip-encoded as before |
| Gate daemon and coordinator | daemon older | The configuration may come gzip-encoded; Go's client undoes it. Else as before (11 §9.4) |
| Relay and coordinator | relay older | The same for `relay/sync` (08 §4.3) |

- **What `v0.5.19` as `client_version` changes: nothing beyond `v0.5.18`.** No component of v0.5.19
  looks for a version at or after v0.5.19. The version decides what it did before: whether the
  coordinator counts the client as old (`-withhold-from-old-clients`) and whether peers send it
  punch calls (00 §9.2). The five new things go by what a client itself lists or sends.
- **The first map after an update.** Between the start of a v0.5.19 client and the arrival of its
  first report in its peers' maps, peers start in the clear; it answers in the clear (06 §7.11).
  After a **downgrade** the reverse: for as long as peers hold a map that still lists the
  capability, they send sealed frames that the older client drops, and the pair's exchange completes
  by the older client's own start. That takes one sync of each, normally seconds.
- **Going back to an older binary.** A v0.5.18 client reads the state file of a v0.5.19 client
  (12 §12.5.1), a v0.5.18 master the store of a v0.5.19 master: it leaves out `policy.node_names` on
  the next `policy set`, and the `.delta` files beside its releases mean nothing to it (13 §13.5).
- **Coordinator rules a client meets.** Under a v0.5.19 coordinator an enrollment or a rename can be
  refused for a name that a DNS record holds by its short name, exactly as one is for a name that is
  taken (02 §5.3, §7.8; 03 §12.2), and an SSH certificate request gets 403 `no node "<target>" that
  this node can reach` where an older coordinator told more. None needs a client change.
- **Relays and gate.** A v0.5.19 relay or gate under an older coordinator behaves as under a new
  one. The gate's new limits are seen by its visitors: 431 (on HTTP/2 mostly a closed connection)
  for more than 64 KiB of headers and, while the gate is short of memory, a wait on HTTP/2 (requests
  and uploads) or a connection that closes.
- **Updates.** `v0.5.19` orders above every earlier build of this network, `v0.5.18-N-g…` included,
  so `subspace update` installs it and keeps state and enrollment (10 §6.3). The first update **to**
  v0.5.19 is a whole file, since the client that asks for it is older; the first that can come as a
  delta is the one after it.

### 4.4 What an implementation built from the v0.5.18 contract must change

**Client.** To keep exchanging traffic with v0.5.19 components: **nothing**. Item 1 is needed for
the protection a v0.5.19 client gives its host; items 2 and 3 are fixes; items 4 to 8 are the optional
features, in the order in which they are worth having.

| # | Requirement | Level | Where |
|---|---|---|---|
| 1 | **Guard the mesh address before the host's NAT.** On Linux with nftables: a base chain at hook prerouting, priority −450, that drops what comes in on any interface but the tunnel and loopback for the node's mesh addresses, by the destination the packet arrived with; the host's own bridges (and nothing else) may pass it, and the input chain then still drops what those send to the host's own services. On another system: whatever makes sure that no redirection or forwarding of the host's own comes before the check; where nothing does translation before local delivery, the guard of v0.5.18 is enough | MUST (the effect) | 05 §9.1; 04 §13.1 rule 9, §13.3 |
| 2 | **DNS stub: names are bytes.** Fold `A`–`Z` only; every other byte stands for itself, and a name that has one is sorted (mesh domain, override, other) like any name. A question with a compression pointer gets no reply | MUST (if it answers mesh DNS) | 04 §14.1 |
| 3 | **Direct path in the key exchange.** Let copies of a response that arrive by several ways take turns, and let a copy of the response just accepted that comes late by a direct way of the peer's teach that way | MUST (the first, if it handles messages on several threads) / SHOULD | 06 §7.4, §7.8 |
| 4 | **Sealed frames.** Implement all of 06 §6.4 and §7.11, then list `pq-sealed-frames`. From then on frames that begin `53 51 02` arrive from every v0.5.19 peer, at the exchange's port, through the relay, and (with item 5) at the WireGuard port | optional; all or nothing | 06 §6.4, §7.11; vectors/sealed |
| 5 | **WireGuard's path for the exchange.** Only if the WireGuard socket is the client's own. Take `53 51` frames at it, hand them to the exchange, answer from it; start there with peers that list the capability; then list `pq-wg-port` | optional; all or nothing | 06 §7.12, §7.13 |
| 6 | **Maps as changes.** Keep the payload of the map last taken, send `map_hash` and `map-delta` in every sync, apply the answer, ask whole when that fails | optional | 03 §5.8, §5.1.3; vectors/mapdelta |
| 7 | **Compact Deliver.** Read first bytes `0x80` to `0x8f` from the relay's UDP address and on the stream, then ask for `compact-deliver` beside `bind-check` | optional | 07 §3.16, §5.6; vectors/compact |
| 8 | **Updates as deltas.** Send `Subspace-Delta-From`; apply `SSDELTA1`; fall back to the whole file once. Of no use on a platform the coordinator holds no earlier binary for (Windows and Android, as published) | optional | 10 §4.4; vectors/reldelta |
| 9 | **gzip.** If the client's HTTP library adds `Accept-Encoding: gzip` or the client does: decode sync answers, and bound the decoded size | MUST (if it asks for it) | 03 §5.9 |
| 10 | **Status**, for a drop-in replacement: `pq_path` can be `wireguard`; `ReleaseInfo` has `delta` | MUST (if it shares upstream's CLI) | 12 §12.2.5, §12.2.6 |
| 11 | Show left-out peers (`key_changes`) in every form of status, not in one only (upstream's own terminal form leaves them out: 12 §12.1.5) | SHOULD | 04 §10.2; 12 §12.1.5 |
| 12 | **Report `client_version` truthfully.** A client that acts on punch calls (07 §10.2) SHOULD report exactly `v0.5.19` once it is what this contract describes; one that reads WireGuard's socket itself and doesn't act on them MUST NOT report a string at or after `v0.5.16` | SHOULD / MUST NOT | 00 §9.2 |

What a client does **not** need to change: enrollment, the node API calls and their statuses, the map
signature check, every keyx message, frame version 1, every relay frame, relay registration, the punch
exchange, the update endpoints, any timer.

*Order of work for the two clients built from this contract.* Item 1 first where it applies (on
Android there is no such chain to make: what matters there is 05 §9.1's effect). Then item 9, if the
HTTP library asks for gzip by itself. Three new things can reach a client that did nothing: gzip;
after a restart of the coordinator, KEM keys by hash where they used to come in full (a client that
lists `kem-hash` asks with `need_kem` when it lacks one, as before); and fewer Status frames. Then 2
and 3. Of the optional ones, 4 hides from the network which nodes exchange keys and
keeps others from disturbing an exchange; 5 saves the relay for pairs whose exchange port is shut; 6
and 7 save bytes, 6 most where maps are large and change often, 7 most for a client that is often
relayed.

**Coordinator.**

| Requirement | Where |
|---|---|
| Copy `pq-sealed-frames` and `pq-wg-port` from a node's last report into `caps` of its entry in its peers' maps (after `pq-resp-tag`, in this order); without this no pair uses them | 04 §5.5, §8.3 |
| MAY answer a sync that lists `map-delta` and names a map it holds with the change; MUST send a whole map in every other case. MUST NOT take `map_hash` for part of the report | 03 §5.1.2, §5.8 |
| MAY gzip whole maps, gate and relay configurations; MUST NOT gzip what carries a secret | 03 §5.9 |
| MAY serve deltas; one that doesn't ignores the header | 10 §4.4, §5.4 |
| MUST refuse names that would answer for a DNS record's short name; MUST limit how many names a user tries | 00 §5.2; 02 §5.3, §7.6 (e), §7.8; 04 §5.1 |
| MUST ask for approver and credential again in the commit | 02 §6.11 |
| MUST say of an unreachable SSH target only that there is none | 09 §4.1 |
| MUST NOT let a rule pass to another node unsaid when the same policy is set again: keep the node names of a policy, refuse one whose names have moved; `-moved` | 13 §13.6.6 |

**Relay.** SHOULD offer `compact-deliver` and then MUST follow 07 §3.16 to the letter (which body a
payload gets is part of what is charged, §8.2); SHOULD send one Status per burst (07 §7). Nothing is
required for interoperation.

**Gate.** SHOULD bound headers, requests per HTTP/2 connection, connections and memory (11 §7.2).
The numbers are upstream's; a replacement may choose others.

### 4.5 Corrections to the v0.5.18 text

Places where the v0.5.18 contract was wrong, or said less than the code did, about v0.5.18 itself.
Those a client author is most likely to have built on come first.

| # | What the v0.5.18 text said | Now | Where |
|---|---|---|---|
| 1 | 00 §9.2 told a client built elsewhere in one place to report `v0.5.18` and in another not to; and gave `punch2` and `pq-large-fragments` to peers "at a release" | One rule: report the release whose contract you follow, if you act on punch calls. The two caps go to every peer entry under `-withhold-from-old-clients` or when both nodes sent a session token, else when the peer sent one and is at or after v0.5.8; builds after a release count as that release | 00 §9.2; 06 §7.2; 07 §10.1 |
| 2 | 06 §7.7 and §8 had the clocks of a pair at most 2 minutes apart | Only the first Init of a run must be dated within 1 hour of the responder's clock; after that, newer than the last taken | 06 §7.5, §7.7, §8 |
| 3 | 06 §6.2 left open the order in which several messages from one assembly are tried, and what a fragment under the id of a completed message does | Stated, step by step | 06 §6.2, §8 |
| 4 | 07 §10.2, §12.2, §13 and §14 sent punch calls to exact releases only | To every version at or after v0.5.16, builds after a release included | 07 §10.2; 03 §5.1 |
| 5 | 07 §10.4 gave the second rule for moving to a confirmed address by reference only, without its conditions | Both stand there: with traffic counters and without (a handshake under 150 s old, and the endpoint on the relay) | 07 §10.4, §11.5 |
| 6 | 07 §15 left open whether a punch call counts as a frame sent to the peer for the silent rounds | It does | 07 §15 |
| 7 | 05 §4.2 left out what else reaches the WireGuard port, 05 §12.2 read as if a client without an exit guard were allowed one gap | Corrected: no guard is a gap that has to be reported, not a permission | 05 §4.2, §12.2 |
| 8 | 12 §12.1.5 said that `subspace status` prints `LEFT OUT (keys changed)` | Only the piped form and `--json` have it; the styled form of a terminal leaves it out. A replacement SHOULD NOT copy that | 12 §12.1.5 |
| 9 | 12 §12.5.1: losing `release-sequence` was said to lose only a warning | It costs the refusal of an older manifest until the next offer | 12 §12.5.1; 10 §3.2 |
| 10 | 10 §4 asked a client to make one manifest request per update | Upstream makes two, one for the check and one for the staging; what is limited is the rate and, per update, the file requests | 10 §4 |
| 11 | 00 §5.2 answered a held name on the account page with 403 | 409 | 00 §5.2; 02 §7.8 |
| 12 | 02 §7.8, 00 §5.7 and 01 §7.1 had a freed name free at once | For its last owner only; for others 24 hours later | 00 §5.2 |
| 13 | 09 §4.1 said that a superadmin's device sees every node | It sees what policy and its role show it | 09 §4.1 |
| 14 | 08 §6.1 listed the fields of a tombstone wrongly; 13 §13.2.14 and §13.6.4 left out checks | Corrected | 08 §6.1; 13 |
| 15 | Many sentences said "v0.5.16" for "the present release" | They name the release that brought the thing in, or none | all |

## 5. Interop hazards worth knowing first

Items 1–14 of the v0.5.16 README (§5 there) except 2 and 6 (replaced by items 1 and 2 of the v0.5.17
README), 1–4 of the v0.5.17 README and 1–10 of the v0.5.18 README except 9 (item 13 here) still
hold. New or changed in v0.5.19:

1. **Listing a capability is a promise with immediate effect.** A client that lists
   `pq-sealed-frames` is sent sealed frames by every v0.5.19 peer from their next map on, and
   nothing makes them try the clear when it doesn't answer. A client that lists it because its map
   parser copies unknown names back, or before the receiving half is finished, keeps its own
   exchanges and answers none of its peers' (06 §7.11). Finish, test against `vectors/sealed`, then
   list.
2. **The names in `caps` of a peer entry are about the peer; the names a client sends are about
   itself.** They look the same. Knowing how to seal is no reason to seal: the peer's entry is.
   Answering is the exception: an answer goes as the question came, whatever the entry says
   (06 §7.11).
3. **Junk that begins `53 51` or `0x80`–`0x8f` reaches the WireGuard port on purpose now.** Whoever
   feeds a stock WireGuard engine from a socket of its own has to take these out first, in the order
   of 06 §7.12, and before that what claims to come from a virtual address (05 §4.2). A client with
   none of the capabilities is not sent them by a peer or relay that is up to date, and must drop them
   without an answer.
4. **A compact Deliver names its sender by place, and the place is of the bundle of *that*
   registration.** A client that renews its relay session while the old connection still delivers,
   and looks places up in the newest bundle only, drops frames or credits them to another peer: on
   the stream there is no MAC to catch it (07 §3.16).
5. **The 24-bit counter needs a window that is moved by everything.** Status and BindAck share the
   counter with both forms of Deliver. A client that advances its "highest accepted" by Delivers
   alone falls behind (07 §3.12, §3.16).
6. **What a node may name by `map_hash` is what it received, byte for byte, and only after checking
   it.** Not the map it applied (04 §10.2 may have left peers out), not a re-encoding of it, not one
   it refused. The coordinator also takes the name as the word that the node has the KEM keys of
   that map (03 §5.1.3): a client that names a map must have kept them.
7. **An unknown media type on the sync is a new failure mode.** A client that lists `map-delta`
   **and sends `map_hash`** can get a 200 that is not JSON. A client that has the capability in its
   list and parses only JSON fails every sync (03 §5.8.2).
8. **gzip arrives uninvited.** Many HTTP libraries ask for it on their own and undo it on their own;
   some do the first without the second when the application sets the header itself (Go's transport
   is one). The coordinator goes by the header alone (03 §5.9).
9. **Zero bytes at the end are padding, not content.** The change of a map ends in 0 to 255 of them;
   a decoder that insists on the end of the input after the last step refuses good maps (03 §5.8.2).
10. **The guard before NAT has an exception list that must not be guessed.** A bridge of the host's
    own is one that is no port of anything, has at least one port, and has only ports made by the
    host (`veth`, `tun`, `dummy`); a bridge with the host's uplink in it, or with no port, is not
    one. Let everything named `br…` through, and the guard is open to the network it was made
    against (05 §9.1).
11. **Fewer Status frames.** A sender that counts refusals, or that waits for a Status for each
    frame it sent, gets one per 250 ms for a run of frames to one destination. `LimitReached` still
    holds until the time it names (07 §7).
12. **A policy that was fine yesterday can be refused today.** `master policy set` exits with an
    error when a `node:NAME` in the file stands for another node than when the policy was last set.
    Scripts that set policy from a file have to handle it, or say `-moved` after somebody has looked
    (13 §13.6.6).
13. **No Windows or Android build is published**, so the coordinator has nothing to make a delta
    from for those platforms, and their clients' `client_version` is a promise made by hand
    (00 §9.2).

## 6. Scope limits

- v0.5.14 and earlier (the old network) are not specified here; see the v0.6.0-next README
  §4.3 for what fails against them, and [`../v0.5.12/`](../v0.5.12/) and earlier for their own
  contracts.
- `midway` itself is described only as far as client and coordinator must serve it, plus its
  request handling where it affects them (11).
- The web UI's HTML/CSS and the styled terminal output are informative; the web routes,
  cookies and WebAuthn ceremonies are normative (02 §8).
- The live network was not contacted for this contract: the release vector is the publisher's signed
  release directory, and what a master serves once v0.5.19 is published follows from the code
  (10 §4.3). No mixed pair of versions was run as programs; statements about mixed pairs (§4.3)
  follow from the releases' code, upstream's tests, and the live checks of `vectors/sealed` and
  `vectors/keyx`, which play a peer with and without the capabilities. Nothing here was run on a
  Linux host: the guard before NAT, the watch by announcements, the batched UDP of Linux and `relay
  install` are described from the code and its unit and integration tests (05 §14).
- **The new formats were taken from the text alone, twice.** For each of `map-delta`, `SSDELTA1`,
  sealed frames and compact Delivers, two readers who had this contract and no access to upstream
  each wrote a decoder from the chapter (and for sealed frames an encoder), and ran it on the
  vectors. All values came out; what they had found unclear was then settled in the text.
- The vectors and the release checks were run against an export of the tag on darwin/arm64 only,
  with Go 1.27.5.
- Example addresses in maps, filter vectors and SSH examples are private ranges taken from
  upstream tests (`10.96.0.0/12` and its subnets) or documentation ranges; they do not
  describe any deployment. The deployment scripts are described only as far as earlier
  contracts did (what a host put up by them runs under); account, instance and bucket names
  are not part of this contract.
- **Citations.** The citations of the v0.5.18 contract (3,375, counting one of several places in a
  file once) were carried to `v0.5.19` by git's diff hunks (`git diff -U0`), and for each the text
  of the cited lines at the two commits was compared: all but 376 cite lines whose text is
  byte-identical at both commits. Of the 376, 272 begin and end on unchanged lines and so still
  bound the same function or block, whose inside this release changed; the first or last line of the
  other 104 was itself touched. All 376 were read again and corrected where they had to be. Every
  citation written for this contract was read at the tag, and all 4,627 ranges of lines cited in
  the chapters now (3,658 different ones) lie within their files at `90cb22d`. Citations of lines
  this release did not change were not read again.
