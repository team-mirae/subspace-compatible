<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.18 — interface contract

This directory specifies every externally observable interface of subspace as of upstream tag
**`v0.5.18`** (commit `531a0a2` on branch `main`): wire formats, HTTP APIs, cryptographic
protocols, certificate profiles, timers, local interfaces and the behavior each component must
exhibit so that an independently built client, coordinator (`master`), relay or gate (`midway`)
interoperates with the real v0.5.18 implementations of the others.

v0.5.18 is the fourth release of the redesigned network (tags `v0.5.15` … `v0.5.18`). It is 65
commits after v0.5.17, whose contract, [`../v0.5.17/`](../v0.5.17/README.md), lists what changed
before. This one is a later state of the same network: §4 lists what changed since v0.5.17 and
nothing older. Upstream calls the bulk of it "round-11 fixes" (five topic branches and the
commits after them); with them come three larger pieces: a client **pins its peers' keys** by
node id, a release manifest **names its commit and toolchain** and an older manifest is
refused, and the coordinator **builds a map only for a change that can show in it**.

**No wire format was removed or changed.** v0.5.18 adds four optional JSON fields
(`call_mapped_only`, `key_changes`, and `commit` and `go` in the release manifest), none
negotiated; every mix of v0.5.16, v0.5.17 and v0.5.18 components works (§4.3).

**Version names.** As in the earlier contracts: "v0.5.14 and earlier" (or "the old network")
means the design that tags up to `v0.5.14` carry; there is **no compatibility** with it in either
direction. The contract named v0.6.0-next is older than v0.5.16 despite its number. Text carried
from the v0.5.16 and v0.5.17 contracts that names one of those releases where nothing changed
since describes v0.5.18 as well.

## 1. Release identity

| Item | Value |
|---|---|
| Contract name | `v0.5.18` |
| Upstream commit | `531a0a2` (`531a0a23d8197ffaf2ec533e1a97e8ba36f1a7be`), tag `v0.5.18` (an **annotated** tag, 2026-12-21T14:40:18Z, "round-11 fixes, peer key pinning, release provenance, master map building"), on branch `main` |
| Ancestry | `3819414` (tag `v0.5.17`) → 65 commits → `531a0a2` (tag `v0.5.18`): 60 changes and **5 merges**. First parents: `2586357`, `7532dac`, `6bccf48`, `770428b`; then the merges of `r11-datapath` (`650f533`: `bea9845`, `dc00429`, `1ad2bea`, `de59db0`), `r11-auth` (`055f12f`: `e16372a`, `5882e70`, `e8c66d1`, `634d968`, `1f1f83b`), `r11-control` (`d40227d`: `a893266`, `7f7eecf`, `db753ce`, `1e152e3`), `r11-relay` (`d390149`: `d5b5084`, `1a068dc`, `0d2ee4c`, `3d78343`, `b3c4e32`, `9ebeb9a`, `0ca96de`) and `r11-host` (`e901448`: `347b999`, `df72310`, `a1ea960`, `1bf0b86`, `4a62b5e`, `1771b2a`, `17f86c2`), each into `r11-fixes`; then 29 commits, `6a99327` … `531a0a2`, one of which (`de7b10e`) reverts another (`dcc97fd`) |
| Version string | **`v0.5.18`**, a release `vX.Y.Z` (see `00` §9.2, `10` §3.1). Builds of other commits made by `scripts/deploy-next.sh` link `git describe --tags --always --dirty` into `core.Version` (`v0.5.18-N-g<hash>`, `-dirty` if built from a modified tree; before the tag was made the same commits described themselves as `v0.5.17-N-g<hash>`); the version gates place such a build at its release |
| Toolchain | **Go 1.27.5** (`go.mod` now says `go 1.27.5`, and the release build refuses an older toolchain; v0.5.17 was built with 1.27.4), `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.18"` (`scripts/release.sh:189-191`); the script builds everything twice and requires the two builds to be the same (10 §7.1) |
| Signed release | **yes**: manifest `version` `v0.5.18`, `sequence` 1797864636, created `2026-12-21T14:50:36Z`, expires `2027-06-19T14:50:36Z`, and, new, `commit` `531a0a23d8197ffaf2ec533e1a97e8ba36f1a7be` and `go` `go1.27.5`, with `subspace` for darwin/arm64, linux/amd64 and linux/arm64 (`10` §1.2, §7.2; [`vectors/release/`](vectors/release/)). `master`, `relay` and `midway` are not in the manifest, and there is **no Windows build** in it |

Reference hashes. The nine binaries were rebuilt for this contract from `git archive v0.5.18`,
outside a repository (`-buildvcs=false`), in an emptied environment (`GOFLAGS=`, `GOENV=off`,
`GOWORK=off`, `GOTOOLCHAIN=local`, `GOPROXY=off`, an empty build cache) with the flags above and
the go.dev Go 1.27.5, on darwin/arm64 (the Linux targets cross-compiled). All nine **equal** the
`SHA256SUMS` of the publisher's own build (`scripts/publish.sh v0.5.18`), and the three
`subspace` hashes **equal** those of the signed manifest: the release is reproducible from the
commit and toolchain the manifest names. The publisher reports that the same nine hashes came
out of a container build (linux/arm64 and linux/amd64 toolchains) and are what was deployed to
the coordinator, relay and gate hosts; neither was checked for this contract, and the live
network was not queried.

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `fe78be10f08076425f0d0739bb8e62159938b37bd324db4416ab401c5f489d36` |
| `subspace` | linux/amd64 | `2e3af289ded864324d7584d3d5db408c2413f78264118b125348271ad9f102a1` |
| `subspace` | linux/arm64 | `6bd7235b9f21ee6fb7f2be45a894b5afc347a83625c0d6a9463c607427ad7048` |
| `master` | linux/amd64 | `c337927ceb1d518e30bb824994e7e5498b5b2850822ad6dfaeb267cfc6f3a526` |
| `master` | linux/arm64 | `32cabda63d1bb480e046e00272f2e869bafdfbcd9c171dff7a89f2dc8a43a102` |
| `relay` | linux/amd64 | `08a393b90c56089b77570a6fa06d09b4069b739e8e3a68d94340e1fedca97340` |
| `relay` | linux/arm64 | `a982c34b915920dfd0f3dd0f4d7a4f4d86a676212883dd02795ad7888b80795d` |
| `midway` | linux/amd64 | `d935b3d8bfc276b69bac2d102cf8ef7c20aa49c5f4953eb5b0c1b9ef00011d79` |
| `midway` | linux/arm64 | `e27c43e3fc8bde198ceb8a4cd4b8ce67f9a046118298f09f6b12eeab00401bdc` |

## 2. Documents

| # | Document | Contents |
|---|---|---|
| 00 | [Overview](00-overview.md) | Architecture, trust model, key inventory, naming and reserved names, identifiers, wire encoding conventions (incl. suite-tagged values), HTTP conventions (connection pools, generic errors), capabilities, peer caps and version gates, the version string of a client built elsewhere, compatibility with v0.6.0-next (§9.3) |
| 01 | [PKI](01-pki.md) | CA hierarchy, certificate profiles (mesh TLS certificate for `master.<mesh_domain>`), every TLS connection and its SNI, coordinator fingerprint over the sx1 identity key, revocation, non-X.509 keys (sx1 identity key, Ed25519 ticket, route and SSH keys) and their signing contexts, key sealing |
| 02 | [Enrollment and web](02-enrollment-and-web.md) | Device-code enrollment (sx1 static KEM key, fingerprint, pinned 2727-byte coordinator key), WebAuthn relying party (attestation, key kinds, role rules), bound ceremonies, sessions, registration links, rate limits, full web HTTP surface (incl. `/midway/authorize`) |
| 03 | [Node API](03-node-api.md) | Every node-facing `/api/v1` endpoint, connection pools, SNI, per-node rate limits, sync long-poll and capabilities, renewal, service certificates, client sync loop |
| 04 | [Network map and policy](04-netmap-and-policy.md) | How the master builds each node's map (roles, exit nodes, `caps`, `call_mapped_only`, which reported endpoints are passed on); the sx1 map signature and how a client accepts a map, **the keys pinned by node id (§10.2)**; mesh ranges, peers (which peer may hold `0.0.0.0/0`), packet filter, mesh DNS |
| 05 | [Datapath](05-datapath.md) | WireGuard conformance, handshake budgets (and what a client on a stock engine owes), interface, ports, peers, roaming, PSK installation (30 s / 150 s), kernel vs userspace, guards, unreachable routes, sleep and network changes, **exit nodes** (§12; the table that holds an exit's client to its tunnel, §12.2) |
| 06 | [Crypto suite and keyx](06-suite-and-keyx.md) | The sx1 suite (P-521 + ML-KEM-1024 KEM, ECDSA P-521 + ML-DSA-87 signature, SLH-DSA root signature, HKDF-SHA-512, ChaCha20-Poly1305, tagged encodings); the keyx PSK exchange (types `0x11`–`0x14`, InitAuth, "SQ" framing, engine timers and budgets); test vectors |
| 07 | [Relay protocol](07-relay-protocol.md) | `relayproto` v2 frames and MACs, bindings, punch probes, node↔relay TLS and UDP, tickets (Ed25519), caps, client path selection |
| 08 | [Relay ↔ coordinator](08-relay-coordinator.md) | Relay tranche and enrollment, `/api/v1/relay/sync`, ticket key and rotation, ticket bundles, denylist, relay state and CLI |
| 09 | [SSH](09-ssh.md) | SSH CAs, certificate profiles, forwarding policy, superadmin access, touch approval, managed and system sshd, `subspace ssh` |
| 10 | [Release and update](10-release-and-update.md) | Signed manifest (with `commit` and `go`), release keys (unchanged), version ordering, freshness (an older manifest is refused), update endpoints and flow, the double build; what the next network serves |
| 11 | [midway](11-midway.md) | Gate config and long-poll, a changed `gate_domain` (§2.4), gate-only socket, assertions, `/midway/authorize`, the sign-in callback `/_midway/callback`, the daemon `gate` call, midway's request handling, coordinator ↔ gate compatibility (§9.1) |
| 12 | [Local interfaces](12-local-interfaces.md) | CLIs of `subspace`, `master` and `relay`, daemon control socket, `Status`, state files (incl. the reset of old-network state), service units |
| 13 | [Coordinator internals](13-coordinator-internals.md) | Data model (roles, exit users), store and journal, `master init`, admin commands (incl. `config set gate_domain`), KEK, TLS and ACME, background jobs, IP allocation |
| — | [vectors/suite](vectors/suite/) | Independent sx1 implementation: hash, KDF, KEM combiner known answer, hybrid signature verification (positive and negative), a signed network map and the coordinator fingerprint; checked against upstream |
| — | [vectors/keyx](vectors/keyx/) | Independent keyx implementation: a fully deterministic exchange in both forms (Init/Resp and the tagged Init2/Resp2; all intermediate values, full messages, InitAuth, SQ frames at both cuts), checked against upstream `core/keyx` both ways and against a live `client/pq` responder (timestamp rules of v0.5.17 included; unchanged by v0.5.18's confirmation and reassembly rules) and initiator |
| — | [vectors/relayproto](vectors/relayproto/) | Independent builder for every `relayproto` v2 frame (incl. BindCheck, BindAck, Punch2 and PunchCall), the punch key, the call keys and tags, checked against upstream |
| — | [vectors/pins](vectors/pins/) | **New.** The key pin of a peer (04 §10.2) and the rule that leaves a peer out; the JSON of the fields v0.5.18 adds (`pins` and `exit_node_id` in the state file, `key_changes` in a sync request and what it does to the report hash, `call_mapped_only` in a peer entry, `commit` and `go` in a manifest) and the manifest freshness rule; written out by hand and checked against upstream's types |
| — | [vectors/release](vectors/release/) | The signed v0.5.18 manifest and its two signatures (`10`) |

**Vectors.** Each was run for this contract against an export of tag `v0.5.18`
(`git archive v0.5.18`, outside the upstream checkout), with Go 1.27.5 on darwin/arm64.

- `suite`, `keyx`, `relayproto`, `pins`: each is a Go program, standard library only apart from
  the upstream packages it cross-checks; `go run .` in the directory, with `go.mod`'s `replace`
  pointing at an upstream checkout, prints its `expected-output.txt` byte for byte (the keyx
  run binds UDP ports on 127.0.0.1; relayproto and pins end with `ALL CROSS-CHECKS PASSED`).
  Their `go.mod` files now say `go 1.27.5`, which upstream's module requires.
  - **`suite`, `keyx` and `relayproto` did not change**: run against v0.5.18 each prints the
    v0.5.17 file byte for byte (50, 136 and 73 lines). No frame, message, key schedule or check
    they exercise changed in this release; the generators differ from v0.5.17's in comments and
    in the `go` line only. What v0.5.18 changes in the key exchange (which answered exchange is
    confirmed, alternative fragments, where a rotation is sent, the low ECDSA `s` of a signer) is
    behaviour on one side that the existing live checks pass through unchanged and no
    deterministic vector captures: upstream's own tests cover it
    (`client/pq/harden_test.go`, `core/crypto/suite/suite_test.go`).
  - **`pins` is new** (49 lines): see the table. Its filter table is this contract's own
    statement of the rule of 04 §10.2 (upstream's `pinStore` is unexported; its cases are those of
    `client/daemon/pins_test.go`); everything else in it is checked against upstream's exported
    types (`client/state`, `core/api`, `core/release`).
- `release`: **changed**, as with every release: the v0.5.18 manifest (606 bytes, the first with
  `commit` and `go`) and its two signatures, byte for byte as `scripts/publish.sh v0.5.18` signed
  them (10 §3). Checked with `release.Verify` and the compiled-in keys of the tag: the bundle
  verifies, and each of the 31,832 single-bit flips of the manifest or either signature is
  rejected (4,848 in the manifest, 512 in the Ed25519 signature, 26,472 in the ML-DSA
  signature). The release keys have not changed, so the v0.5.17 and v0.5.16 manifests in
  [`../v0.5.17/vectors/release/`](../v0.5.17/vectors/release/) and
  [`../v0.5.16/vectors/release/`](../v0.5.16/vectors/release/) still verify under them; a v0.5.18
  node that was offered the v0.5.18 manifest refuses both as older (10 §3.2). The v0.5.18
  manifest also verifies with the code of tag `v0.5.17`, which ignores the two new fields.

There is no vector for the gate assertion (11 §5.2): its bytes are given in the chapter, and
the signature is plain Ed25519 over context ‖ payload. The list of top-level domain names that
new node names are checked against (00 §5.7) is not reproduced either; it is upstream's
`core/validate/tlds.txt`.

## 3. What to read to build one component

All: **00, 01, 06 §2** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14 (**§10.2: key pins**), 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps); 05 §12 (exit nodes, optional) |
| **Coordinator** (`master`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (which peers get an exchange) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |
| **Gate** (`midway`) | 11, 03 (as a node), 12 §12.2 (gate socket) | 01 §8 (route key) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real upstream behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`, `docs/deploy-next.md`) differ from what the code
does; this contract follows the code. Between v0.5.17 and v0.5.18 upstream changed four documents with the code (`docs/spec.md`,
`docs/relay.md`, `docs/deploy-next.md`, `docs/operations.md`); each chapter's "Docs vs code"
section has a v0.5.18 entry that says what the new text states, where it agrees and what it
leaves out, and 00 §10 has the overview. No contradiction between the new text and the code was
found; one stale code comment was closed (06 §11).

**A client built from the v0.5.17 contract** finds everything it has to change in §4.4, with
the chapter section that specifies each item.

## 4. Changes since v0.5.17

Upstream `v0.5.17..v0.5.18` is 65 commits: 60 changes and 5 merges (§1). They touch 170 files,
74 of them tests, and add `client/daemon/pins.go`, `client/datapath/outguard.go`,
`client/netlink/outguard.go`, `core/dumpable_*.go` and `client/cmd/subspace/sshsocket_*.go`.
Every commit is in the table below. "Where" names the chapter section that specifies the
change. Rows marked † are security-relevant (§4.2). A change that is not observable by another
component or by a user of the CLIs is marked *internal*.

### 4.1 The changes

**Wire and file formats (all optional, none negotiated)**

| Commit | Component | Change | Where |
|---|---|---|---|
| `6287cf3` | Client †, coordinator | **A peer's keys are the ones its node id was first seen with.** The client keeps, per node id, the SHA-256 of the peer's WireGuard key and of its static KEM key (`pins` in `state.json`; 4096 ids; kept after the peer leaves the map) and applies a map **without** a peer whose keys differ: the peer is not configured and nothing is admitted from its id or its mesh addresses. Status shows it (`key_changes`, `LEFT OUT (keys changed): …`), and every sync request carries the node ids in the new field **`key_changes`**, which the coordinator logs. `subspace logout` forgets the pins | 04 §10.2; 03 §5.1, §5.3; 12 §12.1.5, §12.2.5, §12.5.1; 00 §3 |
| `6287cf3` | Client † | **The exit chosen is a node, not a name.** The state keeps `exit_node_id`; the same name under another node id is not used (traffic is held as for an unavailable exit) until `subspace exit NAME` is run again | 04 §12.7; 05 §12.1; 12 §12.1.15, §12.5.1 |
| `eaba242` (after `dcc97fd`, reverted by `de7b10e`) | Coordinator †, client † | **`call_mapped_only`**, a new field of a map's peer entry: set for a gate host that may only answer the node. In punch calls to such a peer, and in answers to its calls, the client lists only its relay-observed mappings, none of its interfaces' addresses. (The first attempt did this for every answer-only peer and was reverted: a node behind a NAT on the caller's own network is reached by the interface addresses alone) | 04 §5, §8.3, §12.10; 07 §10.2 |
| `0c8362a` | Release tool, client | **The manifest names the commit and the toolchain**: optional signed fields `commit` and `go`, checked for form by `Verify`, printed by `releasetool show` and by `subspace update`. `scripts/release.sh` builds everything twice, with two empty caches, and leaves nothing behind when the results differ. `go.mod` says `go 1.27.5`, and the release build refuses an older toolchain | 10 §1.1, §1.2, §3 rule 8, §6.2, §7.1–§7.3 |
| `0fdc01e` | Client † | **A manifest older than one the node was offered is refused**, not warned about (`ErrOlder`): a lower `sequence`, or none once the node has seen one. New `ReleaseInfo.sequence` on the control socket, which the CLI's own check uses | 10 §3.2, §6.1, §6.2; 12 §12.1.10, §12.2.6 |
| `ce65ee7` | Coordinator † | **A freed node name is kept from other owners' nodes for 24 h** (a map lease) after a rename or a deletion; new store fields `node.held_names`, `tombstone.held_names`, `tombstone.owner_user_id`. Refused as "taken" | 00 §5.2; 03 §12.2; 02 §5.3, §7.8; 09 §3.6; 13 §13.2.8, §13.2.18, §13.2.18a |

**Client**

| Commit | Component | Change | Where |
|---|---|---|---|
| `7f43a9a` | Client † | **An exit's client is held to its tunnel by a table, not by routes alone.** While internet traffic is routed into the tunnel, what would leave by another interface for a public address is dropped, except the daemon's own traffic: on Linux the nftables table `subspace_out` (the daemon's sockets carry `SO_MARK` `0x20000000`; a 10-minute lease after which it passes everything), on macOS rules in the pf anchor that pass what root's sockets send (the watchdog empties the anchor after a daemon that died). Where the guard can't be installed the exit is used all the same, with a warning; `exit_warning` has a new first text | 05 §12.2, §12.4; 04 §12.9; 12 §12.2.5 |
| `7f43a9a`, `dc00429` | Client † (as exit node) | **The exit's table**: drops what conntrack calls invalid before it forwards for a client; where the exit role itself turned IPv4 forwarding on, forwards nothing between the host's other interfaces | 05 §12.3; 04 §13.4 |
| `700931d`, `2586357` | Client † | **keyx responder: only the newest answered exchange is confirmed.** A Conf for an older answered Init installs nothing and gets no Ack; a confirmed exchange ends the peer's other answered ones; the oldest answered one makes room, not an arbitrary one | 06 §7.5 |
| `363c891` | Client † | **keyx: a forged fragment no longer displaces the real one** (a second, different fragment for a place is kept; every message the fragments make goes to its own check; a completed message is kept 2 s for a late fragment), and **a rotation's Init goes to the last direct address alone only if the map or the peer's WireGuard traffic vouches for that address** | 06 §6.2, §7.1, §7.8, §7.9 |
| `bea9845`, `6a99327` | Client † (kernel datapath) | **The cut after a flushed ruleset.** When the policy table had to be put back, the connections peers opened meanwhile are cut as on a change of rules; the cut also takes connections to anything but the mesh address, and the forward chain drops cut connections too | 04 §13.3 |
| `770428b` | Client † | The datapath replaces an all-zero PSK it is handed with a random one (WireGuard takes zero for none) | 05 §7.1 |
| `1771b2a` | Client † | `ssh setup-host` writes the coordinator's answer into `/etc/ssh` only as one host-certificate line for this host's key and one CA line | 09 §5.6; 12 §12.1.9 |
| `17f86c2` | Client | `ssh setup-host --mesh-only` warns when sshd still listens elsewhere or behind a socket of its own (systemd socket activation, macOS Remote Login) | 09 §5.6; 12 §12.1.9 |
| `1ad2bea` | Client | Mesh DNS: an IPv4-mapped address in a record is answered as an A record of 4 bytes (it was a 16-byte A record in answer to AAAA) | 04 §14.1 |
| `a1ea960` | All four daemons | On Linux `subspace daemon`, `master serve`, `relay serve` and `midway serve` start undumpable (`PR_SET_DUMPABLE` 0) | 05 §11.3; 12 §12.1.2 |
| `de59db0`, `0d2ee4c`, `b3c4e32`, `9ebeb9a`, `0ca96de`, `7532dac` | Client | *Internal*: the filter reads the clock once per packet; relayed datagrams reuse buffers and MAC state; stream frames are read into one buffer; the kernel forwarder reads no more than a relay carries; the keyx key that hides the initiator's identity is wiped after use | — |

**Coordinator**

| Commit | Component | Change | Where |
|---|---|---|---|
| `1666ca2` | Coordinator † | **A public endpoint a node reports is passed to its peers only where the node is seen** (the IPv4 address its syncs come from, or their IPv6 /64), or once a peer confirms having met it there. Private addresses are passed on as before | 04 §6.3 |
| `a893266` | Coordinator † | **`ssh_as` grants logins only on a rule whose ports reach tcp/22**; `policy set` refuses such a rule otherwise and reads its file strictly (one JSON value, exact key names, no duplicates). A stored policy still loads; `master serve` warns | 04 §2.2; 09 §4.1; 13 §13.6.6; 12 §12.3.6 |
| `d614830` | Coordinator † | **SSH certificates are limited per owner** as well as per node: 1000 at once, then one per 2 s, counted where a certificate is about to be issued; 429 | 09 §4.1; 03 §3.1; 13 §13.3.6 |
| `971155b` | Coordinator † | A gate assertion is signed for `user` routes only; a `mesh` route answers as a route that does not exist | 11 §4; 01 §8.3 |
| `1f1f83b` | Coordinator † | `/midway/authorize`: the form posts by itself only when the request that sent the browser to sign in came from the route; a short-lived cookie `__Host-hs_route_signin` carries that across the sign-in. `Sec-Fetch-Site: same-origin` alone no longer counts | 11 §4; 02 §8.2 |
| `e16372a`, `5882e70`, `e8c66d1` | Coordinator † | Sessions: a sign-in that the user's suspension overtook leaves no session; signing out deletes the session even while it is refused; a sign-in over another user's cookie ends that user's session too | 02 §7.2 |
| `634d968` | Coordinator † | Every assertion is checked once per algorithm (ES256, EdDSA), against the stored key or a decoy, so a failed sign-in costs the same for any credential id | 02 §6.6 |
| `8f01b8a`, `bc18e02` | Coordinator † | A `relay_domain` being set may not lie inside the WebAuthn RP ID; one already stored stays | 08 §3.2; 13 §13.1; 00 §5.1 |
| `9567fc4` | Coordinator, deployment † | New host command **`master fingerprint`**. The reference deployment's relay and gate hosts enroll with `--fingerprint` from it; a new gate node is called `midway-1`, not `midway` | 12 §12.3.6; 13 §13.6; 08 §9; 11 §7.1 |
| `6bccf48` | Coordinator (signer) | Hybrid signatures are made with a low ECDSA `s`; verification still accepts either | 06 §2.5; 01 §8.1 |
| `2a17ee6`, `531a0a2` | Coordinator | **Map building.** Who a node's peers are is worked out once per snapshot of the store; a waiting sync builds its map only for a change that can show in it (a commit, an expiry, a new ticket key, or live state of the node or of a peer its map holds). The maps sent are the same | 03 §5.4; 04 §7.6; 13 §13.9 |
| `7f7eecf`, `db753ce`, `1e152e3` | Coordinator | *Internal*: unique-key checks decode each row once; what was sent to a deleted node is forgotten at the next commit; a map's digest is encoded straight into the hash | 13 §13.9 |

**Relay and gate**

| Commit | Component | Change | Where |
|---|---|---|---|
| `ba0e176` | Relay † | While a session's MAC failures are over their pace, frames from the address the session is bound to are checked at a pace of their own, not charged to the source address they share with others | 07 §8.4 |
| `d5b5084` | Relay | A renewed certificate chain is kept only if the relay can still use it (its key, the pinned root, client and server use, its own domain) | 08 §4.6; 01 §3.5 |
| `1a068dc` | Relay | A 204 that comes sooner than 30 s after its request is followed by the next request only when the 30 s are over | 08 §4.6 |
| `3d78343` | Relay, client | Stream writers send the frames already queued in one write (up to 16 KiB); framing unchanged | 07 §3.11 |
| `bf3bb77` | Gate † | **Every proxied request ends with its session, its route and the configuration lease**, not only WebSockets; one the upstream had not answered gets 503. A `GET`/`HEAD` under `/.well-known/` that the route does not serve is no strike | 11 §7 |
| `8265b76` | Gate | Past the configuration's lease the port-80 listener answers 503 and says nothing of any name | 11 §7 |
| `e04800c` | Gate | A client or site at its share of connections makes room with its own longest-idle one | 11 §7 |

**Build, deployment, tests, documents**

| Commit | Component | Change | Where |
|---|---|---|---|
| `b6ec9e8`, `1bf0b86`, `4a62b5e` | Deployment | The install scripts keep every user but root (on the master host also the backup's user) from the instance metadata service; the master installs attestation roots only with the hash taken where they were uploaded; the gate host's enrollment log is root's alone | 08 §9; 11 §7.1 (informative) |
| `df72310` | Build | `scripts/check.sh`: shipped code keeps TLS verification on, a TLS 1.3 minimum (1.2 in three listed files) and imports `unsafe` only where listed | — |
| `347b999`, `b6e63d5`, `0be8584`, `3b8ce5f`, `4d6f514` | Tests | The fuzz run takes every `Fuzz` function; four test fixes | — |
| `4e4c662` | Documents | `docs/operations.md`: host operating-system updates; what to do when the master host is compromised | 00 §10 |

Not changed since v0.5.17: every frame, message and endpoint (06 §3–§6, 07 §3, 08 §4, 09 §4,
11 §2 and §5), the sx1 suite and the keyx key schedule, the release keys and endpoints, the
capability names, and every existing field of every message. The three existing vector outputs
are byte-identical (§2).

### 4.2 Security-relevant changes

**Client** (including clients built elsewhere from this contract)

1. MUST remember, per node id, the WireGuard key and the static KEM key a peer was first seen
   with, across restarts and across the peer's absence from maps, and MUST NOT configure a
   peer, or admit anything from its node id or its mesh addresses, when a verified map shows
   that id with other keys. It MUST apply the rest of the map, SHOULD show the user which peers
   are left out, and SHOULD report their node ids in `key_changes` (04 §10.2; 03 §5.1). This is
   what makes a coordinator that swaps a known peer's keys visible.
2. MUST refuse a release manifest with a lower `sequence` than one it was offered before, and
   one without a sequence once it has seen one; MUST keep the highest sequence across restarts
   (10 §3.2). A signed but superseded release is otherwise installable by whoever answers for
   the coordinator.
3. If it implements exit nodes: MUST use as the exit only the node its user chose, by node id
   (04 §12.7); SHOULD hold public traffic to the tunnel with a packet filter while the exit
   routes are in place, and MUST NOT hold back its own traffic to the coordinator and the
   relays (05 §12.2). An exit node SHOULD drop its clients' packets that connection tracking
   calls invalid and SHOULD NOT become a router between the host's other networks (05 §12.3).
4. In a punch call to a peer the map marks `call_mapped_only`, and in the answer to such a
   peer's call, MUST list only its relay-observed mappings (04 §12.10; 07 §10.2).
5. As keyx responder: MUST NOT install a PSK on a Conf for an exchange that is not the newest it
   answered for that peer (06 §7.5). As receiver: SHOULD keep a second, different fragment for a
   place of a message beside the first and let the message's own check choose (06 §6.2). As
   initiator: SHOULD send a rotation to a single address only when the map or the peer's
   WireGuard traffic says the peer is there (06 §7.8).
6. MUST NOT install an all-zero WireGuard PSK (as before); SHOULD make that impossible in the
   datapath itself (05 §7.1).
7. On a kernel-style datapath (a host packet filter with connection tracking): SHOULD cut what
   peers opened while its table was gone when it puts the table back, and SHOULD cut forwarded
   connections as well as those to the mesh address (04 §13.3).
8. If it writes a coordinator's SSH answer into a system sshd's configuration: MUST write only
   one host-certificate line for the host's own key and one CA line (09 §5.6).

**Coordinator**

9. MUST NOT pass a public address a node reports on to its peers on the node's word alone
   (04 §6.3).
10. MUST hold a freed node name from other owners' nodes for as long as a host may still answer
    to it (upstream: 24 h) (00 §5.2).
11. MUST grant an SSH login only by a rule that itself reaches tcp/22, and MUST bound the SSH
    certificates one owner's nodes are issued together (09 §4.1).
12. MUST answer `/midway/authorize` for a route that is not a `user` route as for one that does
    not exist, and SHOULD let its form post by itself only for a sign-in that started from the
    route (11 §4).
13. MUST make a failed assertion cost the same whether the credential exists and whichever
    algorithm it uses; MUST NOT leave a session behind a suspension; MUST delete a session at
    sign-out whether or not it is accepted at the moment (02 §6.6, §7.2).
14. MUST NOT accept a new `relay_domain` inside the WebAuthn RP ID (08 §3.2).
15. SHOULD set `call_mapped_only` for gate hosts that may only answer a node, and SHOULD bring
    `key_changes` reports to its operator's notice (04 §5; 03 §5.3). SHOULD sign with a low
    ECDSA `s` (06 §2.5).

**Relay**

16. SHOULD go on checking the frames from a session's bound address at a pace of their own
    while that session is flooded with failing frames (07 §8.4), and SHOULD keep a renewed
    certificate only if it can use it (08 §4.6).

**Gate**

17. MUST end every request in progress, upgraded or not, when the session, route or lease that
    admitted it ends (11 §7).

### 4.3 Mixed deployments (v0.5.17 or earlier with v0.5.18)

Same network, same keys, same wire. Each new field is optional; a party that does not know it
ignores it. What differs, by pair:

- **`call_mapped_only`** (map, coordinator → client). *v0.5.18 coordinator, older client:* the
  client ignores the field and lists its interface addresses in punch calls to gate hosts, as
  every client did. *Older coordinator, v0.5.18 client:* the field is never sent; the same.
  Only a v0.5.18 pair keeps a gate host from learning a node's LAN addresses through a call.
- **`key_changes`** (sync request, client → coordinator). *v0.5.18 client, older coordinator:*
  the field is ignored and nothing is logged; the client still leaves the peer out and shows
  it. While the list is not empty the client's report never matches by hash on such a
  coordinator and is sent in full each time (03 §5.1.2). *Older client:* it has no pins and
  takes every map whole; a v0.5.18 coordinator has nothing to log.
- **`commit`, `go`** (release manifest). *Older client offered the v0.5.18 manifest:* it
  verifies (the signatures cover the bytes; the fields are unknown to it) and installs; its CLI
  prints no "built from" line. *v0.5.18 client offered an older manifest:* a manifest without
  the fields is valid; but once the client has been offered v0.5.18's sequence it refuses every
  manifest signed before it (10 §3.2), where an older client only warned.
- **Key pins after an update.** A node that updates from v0.5.17 has no pins: every peer of the
  first map it applies is pinned as seen. Going back to an older binary keeps a state file that
  binary reads; it drops `pins` and `exit_node_id` at its next save.
- **Exit nodes.** Nothing between a client and its exit changed. A v0.5.18 client holds its
  traffic with the guard and follows its exit by node id whatever the exit runs; a v0.5.18 exit
  drops invalid packets whatever its clients run. An exit choice saved by v0.5.17 has no node
  id and takes the first node the map shows under the name (05 §12.7).
- **Key exchange.** A v0.5.18 responder gives no Ack to a Conf for an exchange it answered
  before a newer one of the same peer; an honest initiator of any version never sends one
  (06 §7.5, §10). Fragment handling and the choice of where a rotation goes are local.
- **Coordinator rules a client meets.** Under a v0.5.18 coordinator: a client's public endpoint
  that its syncs do not come from is not passed to its peers until one of them has met it there
  (04 §6.3); a rename or an enrollment under a name another owner gave up within 24 h is
  refused as taken; `ssh-cert` can answer 429 for the owner; a rule's `ssh_as` without tcp/22 in
  the same rule grants nothing. None needs a client change.
- **Coordinator and gate.** A v0.5.18 coordinator signs no assertion for a `mesh` route; no gate
  took one. A v0.5.18 gate ends long requests with their session, which a v0.5.17 gate let run
  on; an older gate with a v0.5.18 coordinator behaves as before.
- **Relay.** A v0.5.18 relay under any master asks again 30 s after a quick 204; an older relay
  asked at once. Clients notice nothing.
- **Updates.** `v0.5.18` orders above every earlier build of this network, `v0.5.17-N-g…`
  included, so `subspace update` installs it and keeps state and enrollment (10 §6.3).

### 4.4 What an implementation built from the v0.5.17 contract must change

**Client.** Nothing below is needed to keep exchanging traffic with v0.5.18 peers; items 1–4
are needed to be a v0.5.18 client in what it protects.

| # | Requirement | Level | Where |
|---|---|---|---|
| 1 | **Pin peers' keys by node id.** Keep, per `node_id`, SHA-256 of `wg_pubkey` (32 bytes) and SHA-256 of the 1701-byte static KEM key, and when the id was last in an applied map; persist them (upstream: `pins` in `state.json`); keep them when the peer leaves the map; forget them only when the enrollment ends (`logout`), or, with 4096 ids held, the one unseen for more than 90 days. On every map about to be applied (the persisted one at start included), after the signature, `issued` and KEM-hash checks: leave out each peer whose keys differ from its pin — remove it from `peers`, drop every `inbound` rule whose `peer` is its id, remove its `/32` and `/128` from the sources of the other rules and drop rules left without sources — and apply the rest. Persist the map as received | MUST | 04 §10.2; 12 §12.5.1; vectors/pins |
| 2 | **Say so.** Show the left-out peers in status (`key_changes`: names, or node ids where an entry has no name; upstream CLI line `LEFT OUT (keys changed): …`), and send their node ids, sorted, as `key_changes` in every sync request while the applied map was taken without them (the field is part of the report and of its hash) | SHOULD | 04 §10.2; 03 §5.1, §5.1.2, §5.2; 12 §12.1.5, §12.2.5 |
| 3 | **Refuse an older release manifest.** Keep the highest `sequence` offered (upstream: `<state>/release-sequence`); fail the release check, `--check` included, for a manifest with a lower sequence, or with none when one is remembered. Apply the same test in the installer's own re-check, with the sequence the daemon returns (`ReleaseInfo.sequence`, new) | MUST | 10 §3.2, §6.1, §6.2; 12 §12.2.6 |
| 4 | **Accept `commit` and `go` in a manifest**, and refuse a manifest in which either is malformed (40 or 64 lowercase hex; ≤ 32 characters starting `go1.`, of `0-9 a-z . - +`). Do not require them. MAY show them when installing | MUST | 10 §1.1, §3 rule 8 |
| 5 | **`call_mapped_only`.** If the client sends or answers punch calls: for a peer whose entry has the field true, list only the (at most two) relay-observed mappings, in unasked calls and in answers; send no call when there is no mapping | MUST (if it implements punch calls) | 04 §8.3, §12.10; 07 §10.2 |
| 6 | **keyx responder.** Number a peer's answered Inits; on a valid Conf for one that is not the newest answered, drop that exchange and send no Ack; on a Conf for the newest, drop the peer's other answered exchanges; when a fifth is answered, drop the oldest | MUST (first clause), SHOULD (rest) | 06 §7.5 |
| 7 | **keyx reassembly.** Keep up to 2 differing fragments for places already filled; when a message completes, pass on every message the fragments make (at most 4); keep a completed assembly 2 s (16 per pool) for a late differing fragment | SHOULD | 06 §6.2, §7.1 |
| 8 | **keyx rotation target.** Send a rotation's first Init to the last direct address alone only if the map lists an endpoint at that address or the peer's WireGuard endpoint is at it; else to every path | SHOULD | 06 §7.8, §7.9 |
| 9 | **Never a zero PSK**, enforced where the PSK reaches WireGuard | SHOULD | 05 §7.1 |
| 10 | **Exit nodes** (only if implemented). Keep the chosen exit's node id (`exit_node_id`) and treat the same name under another id as unavailable, with the text of 04 §12.7, until chosen again. While the exit routes are in place, drop what leaves by another interface for a public address except the client's own tunnel, control and relay traffic; let through loopback, the non-public ranges listed in 05 §12.2 and DHCP; never mesh ranges outside the tunnel; make sure a client that died does not leave the host cut off. Report a guard that is not in place as `exit_warning` beginning `not everything is held to the exit node: ` | MUST (node id), SHOULD (guard) | 04 §12.7, §12.9; 05 §12.1, §12.2, §12.4; 12 §12.2.5, §12.5.1 |
| 11 | **Mesh DNS stub.** Answer an IPv4-mapped address in a record as an A record of 4 bytes, to A queries only | MUST (no 16-byte A record) | 04 §14.1 |
| 12 | **Control socket and state**, for a drop-in replacement: `Status.key_changes`, `ReleaseInfo.sequence`; `pins` and `exit_node_id` in `state.json`, both cleared by logout | MUST (if it shares upstream's CLI or state directory) | 12 §12.1.4, §12.2.5, §12.2.6, §12.5.1 |
| 13 | **`ssh setup-host`** (only if implemented): check the answer before writing (one line each, a host certificate for the host key sent, a CA key line); with `--mesh-only`, warn where sshd stays reachable off the mesh | MUST (the check), SHOULD (the warnings) | 09 §5.6 |
| 14 | Build with **Go 1.27.5 or later** if it builds upstream's module or runs this contract's vectors | — | 10 §7.1; vectors |

What a client does **not** need to change: enrollment, the node API calls and their statuses
(a rename or enrollment refused for a held name, and a per-owner 429 on `ssh-cert`, arrive as
answers it already handles), the map signature check (it must go on accepting either ECDSA
`s`), every keyx message and relay frame, relay registration, and the update endpoints.

**Coordinator.**

| Requirement | Where |
|---|---|
| Accept `key_changes` in a sync request; SHOULD log it. Keep it in the report digest (it follows from re-encoding the parsed request) | 03 §5.1, §5.3 |
| SHOULD set `call_mapped_only` for a gate-tranche peer with no grant toward the node, in full entries | 04 §5 |
| MUST pass on a reported public endpoint only at the sync source address (IPv4) or its /64 (IPv6), or when a peer confirms it; the same test for the endpoint whose /64 admits an IPv6 mapping | 04 §6.3 |
| MUST hold freed node names from other owners for 24 h; refuse as taken | 00 §5.2; 13 §13.2.18a |
| MUST count `ssh_as` only on rules that reach tcp/22; MUST limit SSH certificates per owner | 04 §2.2; 09 §4.1 |
| `/midway/authorize`: `user` routes only; the self-posting form only for a sign-in started from the route | 11 §4 |
| Sessions and assertion checks as §4.2 item 13; `relay_domain` rule as item 14 | 02 §6.6, §7.2; 08 §3.2 |
| SHOULD offer the fingerprint on the host (`master fingerprint`) and read `policy set` strictly | 12 §12.3.6; 13 §13.6.6 |
| MAY build maps only for changes that can show in them; MUST still send every map whose content changed | 03 §5.4 |

**Relay.** SHOULD adopt the own-pace budget for a session's bound address (07 §8.4), the checks
on a renewed chain and the 30 s pacing after a quick 204 (08 §4.6). Nothing is required for
interoperation.

**Gate.** MUST end every proxied request with its session, route and lease (503 for one not yet
answered); SHOULD not count `GET`/`HEAD` under `/.well-known/` as strikes, make room within a
client's or site's share of connections, and answer 503 on port 80 past the lease (11 §7).

### 4.5 Corrections to the v0.5.17 text

| # | What the v0.5.17 text said | Now | Where |
|---|---|---|---|
| 1 | Several sentences named the commit of the contract with the tag of the one before ("the code at `3819414` (tag `v0.5.16`)", "`v0.5.16` at `3819414`", "Every rule without a qualifier applies to `3819414` (v0.5.16)") | Each names commit and tag of this contract | 03 §11; 07 §1, §16; 10 §7.1 |
| 2 | 10 §3.1 said `git describe` without `--tags` prints `v0.5.14-41-g8b04653` "at `3819414`" | That is what it prints at `8b04653`; at an annotated tag it prints the tag | 10 §3.1 |
| 3 | 11 §4 noted that the coordinator signed assertions for `mesh` routes and called it unreachable in practice | v0.5.18 stops signing them and says why it mattered (the answer told a signed-in user that the route exists and whether it lists them) | 11 §4 |
| 4 | 06 §11 recorded that the `awaiting` cap evicted an arbitrary entry although its comment said "the newest few" | Closed upstream: the oldest answered goes | 06 §7.5, §11 |
| 5 | 12 §12.1.9 said "A gate node gets no host certificate (09)", while 09 §4.1.1 says a gate node may still get a **host** certificate | 09 is right (`ssh-host-cert` has no gate check); 12 now says so | 12 §12.1.9; 09 §4.1.1 |

## 5. Interop hazards worth knowing first

Items 1–14 of the v0.5.16 README (§5 there) and 1–5 of the v0.5.17 README still hold, except
v0.5.17's item 5 in its wording (item 9 below). New or changed in v0.5.18:

1. **A peer that is left out stays left out.** A pinned key is never replaced by a later map,
   and nothing but `subspace logout` forgets one. A node whose keys really changed has a new
   node id; a deployment that restores an old store, or re-creates a node **under its old id**
   by hand, gets peers that refuse it (04 §10.2). The pins are trust on first use: they say
   nothing about a peer the node has never seen.
2. **`key_changes` goes to the party it accuses.** The coordinator only logs it. An operator
   learns of a key change from the nodes' own status as surely as from the master's log; a
   client SHOULD make it hard to miss (12 §12.1.5).
3. **A release can no longer be taken back by offering an older manifest.** Nodes that saw the
   newer one fail `update` and `update --check` until a manifest with a sequence at least as
   high is offered; a release is withdrawn by signing a new manifest. The remembered sequence
   is the node's own file (10 §3.2, §9).
4. **A name is not free the moment it is given up.** For 24 h after a rename or a deletion,
   another owner's enrollment or rename under that name is refused exactly like a taken name
   (00 §5.2). Scripts that delete a node and enroll its replacement under the same name must
   keep the owner, or wait; the reference deployment's gate node is the case upstream's
   operations document names.
5. **A public endpoint a node reports may not reach its peers.** A node with a public address
   its syncs do not leave by (a second uplink, a 1:1 NAT it knows about) is offered there only
   after a peer has met it there. A client that relied on its coordinator passing on whatever
   it reported finds fewer candidates in its peers' maps (04 §6.3).
6. **The exit guard drops more than the routes did.** While an exit is used, a second VPN,
   ICMP to public addresses and software that expects a more specific route to carry its
   traffic past the tunnel stop working on Linux (and, for non-root processes, on macOS); a
   daemon that can't mark its sockets gets no guard and a warning. On macOS every root
   process's TCP and UDP passes the guard (05 §12.2, §14).
7. **A Conf can go unanswered by design.** A keyx responder gives no Ack to a Conf for an
   exchange it answered before a newer one of the same peer. An initiator that confirmed an
   exchange after starting a later one (upstream never does) would wait out its Conf retries
   (06 §7.5).
8. **Long requests through the gate now end with the session.** An event stream, a long poll or
   a large download on a `user` route is cut when the visitor's session expires (15 min after
   sign-in at most, 11 §5), not only WebSockets; a client of such a route must expect to
   reconnect and sign in again.
9. **No Windows build is published** (as before). The v0.5.18 manifest holds darwin/arm64,
   linux/amd64 and linux/arm64, and its `commit` and `go` vouch for those three only: a client
   added with `EXTRA_BINARIES` is in the manifest by its hash alone (10 §1.1, §7.3).
10. **Go 1.27.5.** Building upstream's module, or running this contract's vectors against it,
    needs Go 1.27.5 or later; with `GOTOOLCHAIN=local` an older toolchain stops with an error
    instead of fetching a newer one (10 §7.1).

## 6. Scope limits

- v0.5.14 and earlier (the old network) are not specified here; see the v0.6.0-next README
  §4.3 for what fails against them, and [`../v0.5.12/`](../v0.5.12/) and earlier for their own
  contracts.
- `midway` itself is described only as far as client and coordinator must serve it, plus its
  request handling where it affects them (11).
- The web UI's HTML/CSS and the styled terminal output are informative; the web routes,
  cookies and WebAuthn ceremonies are normative (02 §8).
- The live network was not contacted for this contract: the release vector is the publisher's
  signed release directory, and what a master serves once v0.5.18 is published follows from the
  code (10 §4.3). No mixed pair of versions was run; statements about mixed pairs (§4.3) follow
  from the releases' code and upstream's tests. Nothing here was run on a Linux host: the exit
  guard, the exit table's new rules and the kernel datapath's cut are described from the code
  and its unit and integration tests (05 §14).
- The vectors, the wireguard-go interop tests of 05 §2.2 and the release checks were run
  against an export of the tag on darwin/arm64 only, with Go 1.27.5.
- Example addresses in maps, filter vectors and SSH examples are private ranges taken from
  upstream tests (`10.96.0.0/12` and its subnets) or documentation ranges; they do not
  describe any deployment. The deployment scripts are described only as far as earlier
  contracts did (what a host put up by them runs under); account, instance and bucket names
  are not part of this contract.
- **Citations.** The 3,253 citations of the v0.5.17 contract were carried to `v0.5.18` by git's
  diff hunks (`git diff -U0`), and for each the text of the cited lines at the two commits was
  compared: 2,441 are in files this release changed; all but 333 cite lines whose text is
  byte-identical at both commits. Of the 333, 287 begin and end on unchanged lines and so still
  bound the same function or block, whose inside this release changed (the sections that cite
  them were revised where the change matters); the 46 whose first or last line was itself
  touched were read again, and 11 of them corrected. Every citation written for this contract
  was read at the tag, and all 3,373 citations now in the chapters lie within their files at
  `531a0a2`. Citations of files this release did not change were not read again.
