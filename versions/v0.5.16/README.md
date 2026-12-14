<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.16 — interface contract

This directory specifies every externally observable interface of subspace as of upstream tag
**`v0.5.16`** (commit `8b04653` on branch `main`): wire formats, HTTP APIs, cryptographic
protocols, certificate profiles, timers, local interfaces and the behavior each component must
exhibit so that an independently built client, coordinator (`master`), relay or gate (`midway`)
interoperates with the real v0.5.16 implementations of the others.

v0.5.16 is a release of the ground-up redesign that upstream developed on branch `next` (now
`main`) and that replaced the earlier network outright. The previous contract,
[v0.6.0-next](../v0.6.0-next/README.md), described that redesign at upstream `fded081`, before
it had a release, and lists everything that changed from v0.5.12 (its §4). This one is a later
state of the same network: §4 lists what changed since v0.6.0-next and nothing older.

**Version names.** The redesign's releases continue upstream's numbering: `v0.5.15` and
`v0.5.16` are its first two tags, so "v0.5.x" no longer names the old network. In this contract
"v0.5.14 and earlier" (or "the old network") means the design that tags up to `v0.5.14` carry
and that [`../v0.5.12/`](../v0.5.12/) and the contracts before it describe. There is still
**no compatibility** with it in either direction (v0.6.0-next README §4.3, which calls it
"v0.5.x"). The contract named v0.6.0-next is older than this one despite its number: that name
was this repository's own, for a commit upstream never tagged.

## 1. Release identity

| Item | Value |
|---|---|
| Contract name | `v0.5.16` |
| Upstream commit | `8b04653` (`8b046539318c304662ee131d20040c6c2b4953ee`), tag `v0.5.16` (a lightweight tag), on branch `main` |
| Ancestry | `v0.5.14` tag (`ded37f6`) → 16 commits of the redesign → `fded081` (the v0.6.0-next contract) → `be5334a`, `29fee7c`, `2b5e305` → 20 untagged commits, merges included ("round-9" in this contract, §4) → `519639f` (tag `v0.5.15`) → `8b04653` (tag `v0.5.16`) |
| Version string | **`v0.5.16`**, a release `vX.Y.Z` (see `00` §9.2, `06` §7.2). Builds of other commits made by `scripts/deploy-next.sh` link `git describe --tags --always --dirty` into `core.Version` (`v0.5.16-N-g<hash>`, `-dirty` if built from a modified tree), which is not a release |
| Toolchain | Go 1.27.4, `CGO_ENABLED=0`, `-trimpath -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.16"` (`scripts/release.sh:183`) |
| Signed release | **yes**, the first of the redesign that this repository holds: manifest `version` `v0.5.16`, `sequence` 1797087443, created `2026-12-12T14:57:23Z`, expires `2027-06-10T14:57:23Z`, with `subspace` for darwin/arm64, linux/amd64 and linux/arm64 (`10` §7.2; [`vectors/release/`](vectors/release/)). `master`, `relay` and `midway` are not in the manifest |

Reference hashes of this contract's build: `git archive v0.5.16`, built outside a repository
(`-buildvcs=false`) in an emptied environment (`GOFLAGS=`, `GOENV=off`, `GOWORK=off`,
`GOTOOLCHAIN=local`) with the flags above. The three `subspace` hashes are those of the signed
manifest. None was compared with the binaries running on the live network.

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `ba36eea6441019bc023ba79a06f0a29ef9244edaf62930fba71d7f3cd322d48d` |
| `subspace` | linux/amd64 | `b689cafcc01c05ce86b3309297722b4ea62e79f68dd0a5806cb4307ec61a2173` |
| `subspace` | linux/arm64 | `a0bcc358b2b2a97ceb9e839027791ff3c4c043929587def1e2c6bbd254eabae9` |
| `master` | linux/amd64 | `5d2c7231d8a05693d593e0d07954a303d3d53e64b075400d0b067aa011b43068` |
| `master` | linux/arm64 | `0697bf8b066d003d5d91225982da0c1f3414e6239b47ca85bd5780cf7f8bc0cf` |
| `relay` | linux/amd64 | `feaebe288c2151c539600246c2093412bd219bd88b2c52ff04979f31ae0e3ea7` |
| `relay` | linux/arm64 | `5a16ee3b368977b6bdafc312ef67888e10028bececd6e930f0ccd46c3ccd1bf0` |
| `midway` | linux/amd64 | `082cce00b1cecba9c88e9dd8567e7d8f4063000edd98f052088e8e02a02231be` |
| `midway` | linux/arm64 | `bb56fcb82220d98b1a94b492c21f7de639990b7bfdfedb764569aacd2efe5454` |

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
| — | [vectors/keyx](vectors/keyx/) | Independent keyx implementation: a fully deterministic exchange in both forms (Init/Resp and the tagged Init2/Resp2; all intermediate values, full messages, InitAuth, SQ frames at both cuts), checked against upstream `core/keyx` both ways and against a live `client/pq` responder and initiator |
| — | [vectors/relayproto](vectors/relayproto/) | Independent builder for every `relayproto` v2 frame (incl. BindCheck, BindAck, Punch2 and PunchCall), the punch key, the call keys and tags, checked against upstream |
| — | [vectors/release](vectors/release/) | The signed v0.5.16 manifest and its two signatures (`10`) |

**Vectors.** Each was run for this contract against a checkout of tag `v0.5.16`.

- `suite`, `keyx`, `relayproto`: each is a Go program, standard library only apart from the
  upstream packages it cross-checks; `go run .` in the directory, with `go.mod`'s `replace`
  pointing at an upstream checkout, prints its `expected-output.txt` byte for byte (the keyx
  run binds UDP ports on 127.0.0.1; relayproto ends with `ALL CROSS-CHECKS PASSED`).
  - `suite` is that of v0.6.0-next byte for byte: `core/crypto` is identical at `fded081` and
    at the tag.
  - `keyx` keeps the 71 lines of v0.6.0-next unchanged and adds 64 for the tagged form
    (06 §3.5, §4.3): the same exchange as Init2/Resp2 with the response tag, the refusal of a
    flipped tag, and a live `client/pq` pair with and without the capability.
  - `relayproto` keeps the 58 lines of v0.6.0-next unchanged and adds 15 for PunchCall
    (07 §3.15): both call keys, three calls, and the first call as the payload of a Data and
    of a Deliver frame. Its `aead.go` is its own ChaCha20-Poly1305 (RFC 8439), so the sealed
    bytes do not come from the library upstream uses.
- `release`: the v0.5.16 manifest (538 bytes) and signatures, byte for byte as published.
  Checked with `release.Verify` and the compiled-in keys of the tag: the bundle verifies, and
  each of the 31,288 single-bit flips of the manifest or either signature is rejected (4,304
  in the manifest, 512 in the Ed25519 signature, 26,472 in the ML-DSA signature). The release
  keys are those of v0.6.0-next, so the v0.5.12 manifest kept in
  [`../v0.6.0-next/vectors/release/`](../v0.6.0-next/vectors/release/) still verifies under
  them.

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
does; this contract follows the code. Upstream rewrote those documents for the new system in
this range (`2b5e305`: master, relay, midway, keyx, sx1), so the "Docs vs code" sections were
checked again against the new text; the old ones mostly recorded that the documents still
described the old network.

## 4. Changes since v0.6.0-next

Upstream `fded081..v0.5.16` is 25 commits, merges included, in four steps. The tables name
the step that introduced each change:

| Step | Range | What |
|---|---|---|
| `2b5e305` | `fded081..2b5e305`, three commits | `be5334a` (exit nodes on a datapath that can't use one), `29fee7c` (every remaining `zeropoint` name becomes `midway`, protocol names included; `gate_domain` can change after init), `2b5e305` (documents only). §4.1.1 |
| round-9 | `2b5e305..519639f^`, 20 commits, untagged | A hardening change set (merged from upstream branch `r9-fixes`) and the commits around it; no tag carries it alone. §4.1.2 |
| v0.5.15 | `519639f`, tag `v0.5.15` | Owners rename their own nodes. The first tag of the redesign. §4.1.3 |
| v0.5.16 | `8b04653`, tag `v0.5.16` | Punch calls: a relayed peer is asked through the relay to probe this node back. §4.1.4 |

Outside `docs/`, `2b5e305..v0.5.16` touches 250 files, 130 of them `_test.go`. "Where" names
the chapter section that specifies the change. Rows marked † are security-relevant (§4.2).

### 4.1 The changes

#### 4.1.1 `fded081..2b5e305`

| Component | Change | Where |
|---|---|---|
| Coordinator, gate | **Sign-in path.** The coordinator's page for gate sign-in is `GET /midway/authorize` (was `/zp/authorize`, which is gone: 404). `GateConfig.sign_in_url` carries the new path, `/midway/authorize` replaces `/zp/authorize` among the pages sign-in may return to (`next`), and the per-user limit applies to it | 11 §2.1, §4; 02 §7.6, §8.2, §8.4 |
| Coordinator, gate | **Callback path.** The page posts the assertion to `https://<route host>/_midway/callback` (was `/_zp/callback`); the gate serves its callback there and nowhere else | 11 §4, §5.4, §7 |
| Coordinator, gate † | **Assertion context.** Gate user assertions are signed and verified under `subspace-midway-assertion-v1\x00` (29 bytes; was `subspace-zeropoint-assertion-v1\x00`). Payload, encoding, key and verification rules are unchanged | 11 §5.2; 01 §8.3, §8.5 |
| Gate | **Cookies.** State and session cookies are `__Host-mw_state` and `__Host-mw_session` (were `__Host-zp_…`); the namespace the gate strips from requests to upstreams and from upstreams' `Set-Cookie` is `__Host-mw_` (cookies named `__Host-zp_…` now pass through); the state MAC's context is `midway-state\x00` | 11 §4, §5.4, §7 |
| Coordinator (web) | Sign-in page template `midway_post.html`, script `/static/midway.js` (`midway.<12 hex>.js`), form id `midway-post` (were `zp_post.html`, `zp.js`, `zp-post`); `/static/zp.js` is 404 | 11 §4; 02 §8.2 |
| All | **Reserved labels.** `_midway` and `midway` replace `_zp` and `zeropoint`: a node, tranche, group, route or service certificate can't be named `midway` and can be named `zeropoint`; the client's domain check and `subspace exit` use the same list. The store checks the list on every change of a row, so rows already named `midway` can't be changed until renamed | 00 §5.2; 02 §3.2; 04 §14.2; 05 §12.1; 13 §13.2.1 |
| Coordinator | **`gate_domain` can change after init**: `master config set gate_domain <domain>` (checked like the deployment at init, and refused while a DNS record sits at or above the new domain); the running coordinator serves the old domain until restarted; every route then moves to `<label>.<new domain>`. The root CA keeps the old domain among its excluded names | 11 §2.4; 13 §13.1, §13.6.10; 00 §5.1; 01 §3.1 |
| Gate | A configuration with another `gate_domain`: new route names and apex are served, certificates requested for them, old names dropped, WebSockets closed, sessions and sign-in state for the old names no longer accepted (existing behavior of a route whose host changes, now reachable in practice) | 11 §2.4 |
| Client † | **Exit nodes, datapath that can't use one** (upstream: kernel datapath): the chosen exit peer no longer gets `0.0.0.0/0` nor the NAT keepalive; nothing differs from having chosen none, apart from `exit_error` | 04 §12.1, §12.7; 05 §5.3, §5.6, §12.1 |
| Client † | **Kernel datapath never routes a `/0`**: a prefix of length 0 among a peer's allowed IPs makes no route (the userspace datapath already left it out) | 05 §5.4, §12.2; 04 §12.7 |
| Coordinator | Texts: `config set` usage and its error for other variables name both domains; two validation errors and the `--gate-socket` help say midway. `master init`'s built-in default for `-gate-domain` changed (always set it) | 13 §13.2.10, §13.6.10; 12 §12.3 |
| Deployment files | `deploy/zeropoint.service` and `deploy/aws/zeropoint.yaml` became `deploy/midway.service` and `deploy/aws/midway.yaml` (user, group and state directory `midway`); the reference deployment does not use them | 12 §12.6.5 |
| Documents | `docs/spec.md` and the operator documents were rewritten for the new system | the "Docs vs code" section of each chapter |

Two of these rows were overtaken by round-9 (§4.1.2): the chosen exit peer now never gets
`0.0.0.0/0` on any datapath, and the gate again keeps `__Host-zp_` cookies from upstreams, as
well as `__Host-mw_`.

#### 4.1.2 round-9 (`2b5e305..519639f^`)

| Component | Change | Where |
|---|---|---|
| Client, coordinator † | **Tagged key-exchange responses.** A new capability `pq-resp-tag`, listed by a client in its sync `caps` and passed on by the coordinator in `Peer.caps` while the peer has live state. Between two peers that list it the exchange is Init2 (type `0x15`) answered by Resp2 (type `0x16`, a Resp plus a 32-byte `resp_tag`); every other pair keeps Init/Resp. A response is pre-checked before any budget is charged or any decapsulation done; reassembly has three pools; the two sides of a pair have rules for making way and waiting out | 06 §3.5, §4.3, §5.5, §7.10; 03 §5.1.1; 04 §5.5 |
| Client † | WireGuard handshake responses under load: only a response that names an initiation in flight and has a valid `mac1` is worked on | 05 §2.4 |
| Client † | **Exit prefixes.** The chosen exit peer gets a fixed list of 96 IPv4 prefixes (everything but the mesh ranges and the non-public ranges), never `0.0.0.0/0` | 04 §12.1, §12.8; 05 §5.3, §12.1 |
| Client † | **A chosen exit holds by default.** `subspace exit NODE` keeps the exit routes in place and drops internet traffic while the exit is unavailable, from the start of the session; `--fallback` asks for the earlier fail-open behavior. A choice that can't take effect now is refused (unknown or ambiguous name, not an exit in the current map, kernel datapath). A held choice makes a Linux daemon take the userspace datapath; logout forgets the choice. While traffic is held, name lookups stay in the tunnel. `Status` gains `exit_hold`, `exit_blocked`, `exit_warning`, `exit_serve_error` | 04 §12.7, §12.9, §14.5; 05 §12.1, §12.5, §12.6; 12 §12.1.15, §12.2.5, §12.5.1 |
| Client † | While exit routes are in, the daemon's own connections stay outside the tunnel: sockets are pinned before the routes go in, and the coordinator's and the relays' names are looked up over pinned sockets | 05 §12.2; 03 §2.1; 07 §11.9 |
| Client (as exit) † | Serves only `exit_clients` that are IPv4 addresses inside the mesh ranges; forwards only while its host table is in place, never to the host's own addresses and never packets with IPv4 options; IP forwarding is turned on after the table and put back when the role ends (state file `ip-forward`) | 04 §11, §13.4; 05 §12.3; 12 §12.5.1 |
| Client (userspace datapath) † | A packet is taken from a peer only if that peer is the longest-prefix match for its source over all peers' allowed IPs. Outbound, only packets from the node's own mesh address enter the tunnel, a flow may start only toward a peer's address or an exit prefix, and flows have three budgets | 04 §13.1, §13.2, §13.5; 05 §5.3, §9 |
| Client † | Mesh DNS: no service name is answered under a node named like a top-level domain where search domains are installed; bounds on forwarded answers (names of 255 bytes, 8 compression pointers, 512 records) | 04 §14.1 |
| Coordinator † | **New node names can't be top-level domains.** A name on the IANA list (version 2026121000, 1435 names) or one of 14 private-use labels (`home`, `lan`, …) is refused with 400 at `enroll/start` and again by the store, for enrollment and rename. The relay tranche is exempt, and nodes already named that way keep the name | 02 §3.4; 00 §5.7; 13 §13.2.1 |
| Coordinator † | A mesh address freed by deleting or moving a node is given to no other node for 24 h; allocation is refused with its own text when only held addresses remain | 04 §1, §9.5; 02 §5.3; 13 §13.10 |
| Coordinator † | **Hardware-key rule is a store setting.** `hardware_keys` is `enforce` or `warn` (`master init -hardware-keys`, default `enforce`; `master config set hardware_keys`); it is no longer switched on by `-attestation-roots`. A key is a hardware key only if its trusted attestation certificate itself names an approved AAGUID (`master serve -allowed-aaguids-file`). Under `enforce` a superadmin's or admin's other key gets a 403 of its own at registration, sign-in and every bound act, sessions made with it stop being valid, and it approves no SSH touch request. `master key-policy` reports the state | 02 §6.5, §6.12, §7.2; 09 §4.2.2; 13 §13.2.4, §13.6.10, §13.6.12; 12 §12.3.3, §12.3.8 |
| Coordinator † | Per-account daily budget of audit-journal bytes: the web API answers 429 `this account has made too many changes today; try again later` | 02 §7.9; 13 §13.3.6 |
| Coordinator † | Request bounds: `enroll/start` 16 KiB and `enroll/poll` 4 KiB (were 1 MiB); a node, relay or gate body over 1 MiB is refused with 400 instead of being cut off there. A request answered before its body was read has 2 s for the rest of it, or the answer closes the connection | 02 §3.1, §8.5; 00 §8.1, §8.3; 03 §3; 08 §4.1 |
| Coordinator † | `enroll/poll` is rate limited per client address: 429 with `Retry-After` | 02 §4.4; 03 §3.1; 08 §2.1 |
| Coordinator † | Connection pools: full pools make room by address allocation (IPv4 /16, IPv6 /32); the node pool is bounded per owner; a node connection whose certificate is no longer current is treated as anonymous within 30 s; a write stalled for 2 min closes the connection | 02 §8.5; 03 §2.1; 00 §8.1 |
| Coordinator † | Pending tables: a refused `enroll/start` leaves the table as it was; room is made by holdings, not by age alone; pending ceremonies are capped per allocation | 02 §3.5, §6.2 |
| Coordinator, client † | **SSH touch approvals answer for one key and one requester.** A pending approval is bound to the requester's public key and to the new optional `SSHCertRequest.requester` (at most 64 bytes; upstream's daemon sets it from the socket peer's uid); pending approvals are bounded per requester and per node | 09 §4.2, §4.2.3; 03 §4; 12 §12.2.4 |
| Client † | The managed sshd's trust belongs to one enrollment: its files are tied to the coordinator and node they were fetched for, logout removes them, and sshd is stopped when they can't be had for the current enrollment | 09 §5.5, §5.8; 12 §12.1.4 |
| Client † | `subspace trust install` checks the mesh root's name constraints against the enrollment before it installs anything | 01 §3.9; 12 §12.1.7 |
| Relay † | **Both relay checks are on by default.** `RELAY_REQUIRE_BIND_CHECK` and `RELAY_REFUSE_ANY_RELAY_TICKETS` default to true: a session that didn't ask for `bind-check` gets no UDP binding, and a registration with a ticket bundle that names no relay is refused | 08 §9.1; 07 §5.3, §6.5 |
| Gate † | Request headers whose names start with `Zeropoint-` are stripped again, and `__Host-zp_` cookies are kept from upstreams again (with `__Host-mw_`) | 11 §7, §9.3 |
| Gate † | A route is proxied only to a private `target_ip`; any other gets 503 `route misconfigured` and no connection | 11 §2.2, §7 |
| Gate | With ACME, the stored certificate of a name that has had no route for 24 h is removed | 11 §7 |
| Coordinator † | The store refuses to open when its last log record is whole but fails its check; `master repair [-accept-lost-commits]` is the way out | 13 §13.3.5; 12 §12.3.7 |
| Coordinator | `master init` has no built-in names: `-control-host`, `-mesh-domain` and `-gate-domain` are required | 13 §13.4; 12 §12.3.2 |
| Coordinator | `enroll_credential_id` records the key that approved, not the session's key | 02 §5.3 |
| Deployment (informative) | Sandboxed service units, install scripts that check `SHA256SUMS`, metadata access denied to the services; `scripts/publish.sh` uploads through the deployment bucket and Systems Manager and takes its region from the environment | 12 §12.6; 08 §9; 11 §7.1; 10 §7.3, §7.4 |

#### 4.1.3 v0.5.15 (`519639f`)

| Component | Change | Where |
|---|---|---|
| Coordinator, client † | **Owners rename their own nodes.** From the node: `POST /api/v1/node/rename` under the node certificate. From the account page: `POST /api/nodes/rename/begin` and `POST /api/nodes/rename`, approved by a new bound act `node-rename`. Either way the name, FQDN and DNS record change at once, every unexpired certificate of the node and its services is revoked (and listed in every map's `revoked_serials`), and the node is answered 409 until it renews. One limit per node covers both ways: two renames, then one per 2 h. Relay and gate-host nodes are refused (403) and are renamed by an admin, whose `master node rename` now takes the same path | 03 §12; 02 §7.8; 01 §7.1; 04 §7.7; 13 §13.6.4 |
| Client | `subspace rename NEW-NAME`: asks the coordinator through the daemon, then renews at once; state `name` follows | 12 §12.1.17, §12.2.4 |
| Client, gate, relay | What a rename does elsewhere: SSH host certificates and `known_hosts` names (09), a route whose target is the renamed node (11), a relay asking for it (08) | 09 §3.6; 11 §2.5; 08 §3.4 |
| All | Builds of a tag report a release version (`v0.5.15`, now `v0.5.16`); builds at v0.6.0-next and through round-9 reported `v0.5.14-N-g<hash>`, which is not one | 00 §9.2; 10 §3.1 |

#### 4.1.4 v0.5.16 (`8b04653`)

| Component | Change | Where |
|---|---|---|
| Client † | **Punch calls.** A new `relayproto` frame, PunchCall (type `0x33`, 42 to 194 bytes), sealed with ChaCha20-Poly1305 under a key derived from the pair's punch key and the sender's WireGuard key, one per direction. It is never a datagram of its own: it travels as the payload of the relayed WireGuard channel, and lists the addresses the sender can be reached at. The receiver sends a Punch2 probe to each listed address and answers with a call of its own, so a peer behind a NAT that only lets in what it has called out to can be reached directly. Calls go only to a peer whose `client_version` is a release ≥ `v0.5.16`; there is no capability for them | 07 §3.15, §10.2; 05 §5.7; 04 §12.10; 00 §9.2 |
| Client † | A payload on the relayed WireGuard channel that begins with the `relayproto` magic is never handed to WireGuard | 07 §11.6, §12.2 |
| Client | Probing back: a valid probe from an address is answered with a probe to that address while the peer is still relayed. Of the addresses that answer, the best is used and a better one replaces it later; candidates on point-to-point subnets are listed first | 07 §10.3, §10.4, §11.7; 04 §12.4 |
| Relay, coordinator, gate | Nothing: the relay forwards a call like any other payload, and the map already carries `client_version` | 08 §9.2 |
| All | A signed release of the redesign exists; the coordinator answers the release endpoints with it | 10 §4.3, §6.3, §7.2 |

Not changed since v0.6.0-next: the sx1 suite and the existing keyx messages (06), certificate
profiles, TLS names and signature formats (01), the enrollment messages and the fingerprint
(02 §1–§5), the existing `relayproto` frames, tickets and the relay sync format (07, 08), the
release format, keys and endpoints (10).

### 4.2 Security-relevant changes

**Client** (including clients built elsewhere from this contract)

1. MUST NOT add `0.0.0.0/0`, or any prefix that overlaps a mesh range, to any peer's allowed
   IPs. The chosen exit peer gets the exit prefixes (04 §12.8), and only while the current map
   marks it `exit: true` and the client's datapath can use an exit (04 §12.7; 05 §12.1).
   v0.6.0-next still allowed `0.0.0.0/0` for that peer.
2. MUST NOT install a route of prefix length 0 through the mesh interface on any datapath; the
   exit routes are `0.0.0.0/1` and `128.0.0.0/1` (and the two IPv6 halves), and only while the
   exit is in use (05 §5.4, §12.2).
3. MUST accept a packet from a peer only if that peer is the longest-prefix match for the
   packet's source over all peers' allowed IPs, once any peer holds more than its `/32`
   (04 §13.1).
4. MUST NOT send Init2 to a peer whose `caps` lack `pq-resp-tag`, MUST NOT list the capability
   unless it answers Init2 with Resp2, and MUST check a response's form, session and tag before
   it spends anything on it (06 §5.5, §7.10).
5. MUST NOT hand a payload of the relayed WireGuard channel to WireGuard when it begins with
   the `relayproto` magic (07 §12.2). A client that reports a release ≥ `v0.5.16` is sent punch
   calls and MUST treat them as 07 §10.2 says; it MUST NOT send calls to a peer the map does
   not show on such a release, and MUST probe only addresses outside the mesh ranges
   (04 §12.10).
6. Under a held exit choice, MUST NOT let traffic leave directly because the exit is
   unavailable, and MUST keep its own coordinator and relay connections outside the tunnel
   (04 §12.9; 05 §12.2).
7. As an exit, MUST ignore `exit_clients` entries outside the mesh ranges and MUST NOT forward
   to the host's own addresses (04 §13.4; 05 §12.3).
8. MUST NOT keep an sshd serving under trust fetched for another enrollment, and MUST NOT
    pass on a requester that a socket client supplied or an approval made for another local
    user (09 §5.8, §4.2.3; 12 §12.2.4).
9. MUST check the mesh root against the enrollment before installing it into a system trust
    store (01 §3.9).
10. After a rename MUST renew at once and use the new FQDN; the certificates issued under the
    old name are revoked, not left to expire (03 §12.3; 01 §7.1).

**Coordinator**

11. MUST sign gate assertions under `subspace-midway-assertion-v1\x00`; a gate MUST verify
    under that context only (11 §5.2).
12. MUST refuse a top-level domain's name for a new node outside the relay tranche
    (02 §3.4; 00 §5.7).
13. MUST bind an SSH touch approval to the requesting key and requester, and MUST NOT let an
    approval made for one answer for another (09 §4.2.3).
14. Under `hardware_keys = enforce`, MUST refuse a superadmin's or admin's key that is not a
    hardware key of an approved model wherever that key would sign in or approve
    (02 §6.12; 09 §4.2.2).
15. MUST revoke a renamed node's certificates in the same commit as the rename and answer the
    node 409 until it renews (03 §12.2; 01 §7.1).
16. SHOULD keep a freed mesh address out of use for 24 h (04 §1), and SHOULD keep the request
    bounds and limits of 02 §3.1, §4.4 and §8.5.

**Relay**

17. By default MUST give no UDP binding to a session that did not ask for `bind-check`, and
    MUST refuse a registration whose ticket bundle names no relay (08 §9.1).

**Gate**

18. MUST keep cookies whose names start with `__Host-mw_` or `__Host-zp_` away from upstreams,
    in the request it forwards and in upstream `Set-Cookie`, and MUST strip request headers
    whose names start with `Zeropoint-` along with those it sets itself (11 §7).
19. MUST proxy a route only to a private `target_ip` (11 §2.2).

### 4.3 Mixed deployments (v0.6.0-next, builds in between, v0.5.16)

Same network, same keys: any mix of components from `fded081` to the tag works **except a
coordinator and a gate on different sides of `29fee7c`**. Each chapter has the detail for its
own interfaces (00 §9.3; 03 §9.1; 06 §7.10.5; 07 §13; 08 §10.1; 09 §8.1; 11 §9; 12 §12.8).

- **Coordinator ↔ gate: upgrade together across `29fee7c`.** A v0.6.0-next coordinator with a
  later gate, or the reverse, exchanges route configuration and serves `public` routes as
  before, but no sign-in to a `user` route completes: path of the callback, assertion context
  and cookie names differ (11 §9.1). Sessions end at the gate's upgrade in any case. From
  `2b5e305` to the tag, coordinator and gate work in any combination (11 §9.3).
- **Key exchange.** Init2/Resp2 is used only when both peers list `pq-resp-tag` and the
  coordinator passes it on, which one older than round-9 never does; every other pair keeps
  Init/Resp, and an older client ignores the unknown capability (06 §7.10.5).
- **Punch calls** flow only between two clients that both report a release ≥ `v0.5.16`,
  through a coordinator and a relay of any of these versions. A v0.6.0-next or round-9 build
  reports no release, so it is never called and sends no call; the pair punches as before and
  stays relayed where that fails (07 §13).
- **Relays.** A v0.5.16 relay with its default settings serves only sessions that ask for
  `bind-check` and registrations with a per-relay ticket bundle. Clients from v0.6.0-next on
  do both, so nothing changes for them (08 §10.1).
- **Enrollment.** The messages are unchanged. Against a round-9 or later coordinator a name
  that is a top-level domain is refused, and a poll can be answered 429: a client or relay
  that takes 429 for a final refusal abandons the enrollment, though polling at `interval`
  never reaches the limit (02 §4.4; 08 §2.1).
- **Rename.** A v0.5.15 or later client asking an older coordinator gets a plain 404 and
  changes nothing. An older client whose node is renamed by an admin or on the account page
  gets 409 and renews, as it already did for an admin rename (03 §9.1).
- **Exit nodes.** An exit and a client of any of these versions serve each other. An older
  client still gives the exit `0.0.0.0/0` and falls back to direct traffic when the exit is
  gone; an older exit forwards more than 04 §13.4 allows (05 §12.7).
- **SSH.** A client that sends no `requester` shares one bound of pending approvals per node
  (09 §8.1).
- **Hardware keys.** The first v0.5.16 start on an older store records `hardware_keys`:
  `enforce` only if attestation roots were configured and that locks out no superadmin who can
  sign in today, otherwise `warn`. An upgrade refuses nobody by itself (02 §6.12).
- **Stores and backups** move forward unchanged. Going back is not supported: an older
  `master` ignores the fields this release added and drops them from the rows it rewrites
  (13 §13.5).
- **Updates.** `v0.5.16` orders above every earlier build of this network (`v0.5.14-N-g…`,
  `v0.5.15`), so `subspace update` installs it and keeps state and enrollment (10 §6.3).
- **Names:** a row named `midway` written by v0.6.0-next is refused at its next change by a
  later coordinator (00 §5.2); a row named `zeropoint` written by a later coordinator is
  refused at its next change by v0.6.0-next.

### 4.4 What an implementation built from the v0.6.0-next contract must change

**Client**

| Requirement | Where |
|---|---|
| **MUST NOT** give `0.0.0.0/0` to any peer. The chosen exit peer gets the exit prefixes (and the keepalive that goes with them), and only when the client's datapath can use an exit; on any other datapath it is configured like every other peer. A client without exit nodes has nothing to change here | 04 §12.7, §12.8; 05 §12.1 |
| **MUST NOT** route a prefix of length 0 into the tunnel | 05 §5.4 |
| With exit nodes: **MUST** hold traffic to a chosen exit that is unavailable unless the user chose otherwise (`--fallback` upstream), **MUST** keep its coordinator and relay connections outside the tunnel, and as an exit **MUST** forward only for `exit_clients` inside the mesh ranges | 04 §12.9, §13.4; 05 §12.2, §12.3, §12.5 |
| **MUST** take a packet from a peer only when that peer is the longest-prefix match for the packet's source | 04 §13.1 |
| **MUST** use the reserved labels wherever it applies the list (the check of `mesh_domain` and search domains, exit-node names, any local name check): add `_midway` and `midway`, drop `_zp` and `zeropoint` | 00 §5.2; 04 §14.2 |
| **MUST NOT** propose a node name that is a top-level domain's label, unless it enrolls a relay; SHOULD show the coordinator's message on the 400 | 00 §5.7; 02 §3.4 |
| **MUST** keep `enroll/start` bodies under 16 KiB and `enroll/poll` bodies under 4 KiB, and **MUST** treat 429 on `enroll/poll` as "wait `Retry-After`, then poll again" | 02 §3.1, §4.4 |
| **MUST** open its coordinator connections anew after every renewal: a connection made under a replaced certificate is demoted within 30 s | 03 §2.1 |
| **MUST** renew at 409, as before; a rename by the owner now causes it too. SHOULD implement `POST /api/v1/node/rename` | 03 §12; 01 §7.1 |
| **MUST NOT** list `pq-resp-tag` unless it answers Init2 with Resp2, and **MUST** send Init2 only to peers that list it. A client that does not list it changes nothing | 06 §7.10 |
| **MUST** drop a payload of the relayed WireGuard channel that begins with the `relayproto` magic instead of handing it to WireGuard | 07 §12.2 |
| **MUST NOT** report a release ≥ `v0.5.16` as its `client_version` unless it takes punch calls as 07 §10.2 says | 00 §9.2; 07 §10.2 |
| With managed SSH: **MUST** send the same `public_key` in the request that is answered 428 and in every poll, SHOULD send `requester`, and **MUST** stop an sshd whose trust was fetched under another enrollment | 09 §4.2.3, §5.8 |
| **MUST** check the mesh root against the enrollment before installing it into a system trust store | 01 §3.9 |
| Gate host daemon: nothing to change; keep handing `GateConfig` on as received, and expect `gate_domain` and route names to change between two configurations | 11 §2.4, §3 |

**Coordinator**

| Requirement | Where |
|---|---|
| **MUST** serve the gate sign-in page at `GET /midway/authorize`, send that path in `sign_in_url`, accept it (and no longer `/zp/authorize`) as a `next` target, and post the form to `https://<host>/_midway/callback` | 11 §2.1, §4; 02 §8.2, §8.4 |
| **MUST** sign assertions under `subspace-midway-assertion-v1\x00` | 11 §5.2 |
| **MUST** reserve `_midway` and `midway` (and no longer `_zp`, `zeropoint`); SHOULD keep rows already named `midway` usable, and MUST NOT lose them | 00 §5.2; 13 §13.2.1 |
| MAY let `gate_domain` change after init; if it does, **MUST** refuse a new domain that fails the deployment checks or that a DNS record would override, and **MUST** switch `gate_domain`, every route host and the accepted `host` of `/midway/authorize` together | 11 §2.4; 13 §13.1 |
| **MUST** refuse a new node name that is a top-level domain's label, outside the relay tranche | 00 §5.7; 02 §3.4 |
| **MUST** revoke a renamed node's certificates in the commit that renames it, and answer that node 409 until it renews. SHOULD serve `POST /api/v1/node/rename` | 03 §12; 01 §7.1 |
| **MUST** pass `pq-resp-tag` on in a peer's `caps` only from that peer's own live report | 03 §5.1; 06 §7.10 |
| **MUST** bind an SSH touch approval to the key and requester it was made for | 09 §4.2.3 |
| SHOULD apply the new bounds: request sizes, the `enroll/poll` limit, connection pools, the 24 h hold on freed addresses, the per-user journal budget | 02 §3.1, §4.4; 03 §2.1; 04 §1; 13 §13.3.6 |
| MAY enforce hardware keys for superadmins and admins | 02 §6.12 |

**Relay**

| Requirement | Where |
|---|---|
| By default **MUST** give no UDP binding to a session that did not ask for `bind-check`, and **MUST** refuse a registration whose ticket bundle names no relay | 08 §9.1 |
| SHOULD treat 429 on its enrollment poll as transient | 08 §2.1 |
| Punch calls need nothing: they are payloads of the relayed WireGuard channel, forwarded like any other | 07 §13 |

**Gate**

| Requirement | Where |
|---|---|
| **MUST** serve the callback at `/_midway/callback` | 11 §5.4 |
| **MUST** verify assertions under `subspace-midway-assertion-v1\x00` | 11 §5.2, §5.3 |
| **MUST** use its own cookie names consistently (to match upstream: `__Host-mw_state`, `__Host-mw_session`), and **MUST** keep cookies whose names start with `__Host-mw_` or `__Host-zp_` away from upstreams in both directions | 11 §4, §5.4, §7 |
| **MUST** strip request headers whose names start with `Zeropoint-` as well as those it sets itself | 11 §7 |
| **MUST** proxy a route only to a private `target_ip` | 11 §2.2 |
| **MUST** take `sign_in_url` from the configuration (it now ends in `/midway/authorize`), and `gate_domain` and route names from each configuration, following a change of them | 11 §2.1, §2.4 |
| SHOULD drop its sessions' dependence on the old names: none carries over | 11 §9.1 |

### 4.5 Corrections to the v0.6.0-next text

Places where the v0.6.0-next contract was wrong, ambiguous or silent; the behavior described is
the same at `fded081` and here. Several were found by the authors of an independent client
built from that contract.

| # | What the v0.6.0-next text said or left out | Now | Where |
|---|---|---|---|
| 1 | No rule for the `client_version` of a client not built from upstream | The rules that follow from what the coordinator and peers do with the string: it must pass the sanitizer, must not be a plain `vX.Y.Z` unless the client does what that release implies, must be stable per installed build, changes on update | 00 §9.2 |
| 2 | Handshake budgets were a MUST "for a client that runs its own WireGuard engine", and nothing said what a client on a stock engine must do | Stated: none of those rules is required of, or implementable by, a client on an engine it does not control (upstream's own kernel datapath is one); what it still owes its peers | 05 §2.4 |
| 3 | The order of the per-peer and the all-peers budget for checking a response was not given | Per-peer first, the shared one only then, no refund; not observable, either order allowed | 06 §7.4 |
| 4 | README §4.4 said a client "is never made [an exit] if it doesn't run the userspace datapath on Linux", while 04 §12.7 described the apply step failing on other datapaths | The coordinator checks only the node's recorded `os` (`linux`), not its datapath. What a client that can't serve must and need not do when its map has `self.exit` | 05 §12.3 |
| 5 | The reset of old-network state "is written on the next save", without saying when that is | Loading never saves; until an enrollment completes (or `logout`, `exit`, `ssh server`) every start resets again with new keys; a client may write at once | 12 §12.5.1 |
| 6 | The engine's worker lanes read as possibly required | Marked informative: no requirement | 06 §7.5 |
| 7 | The effect of the 150 s PSK lifetime on devices that sleep was not discussed | Stated: every PSK fails closed across a longer sleep, this is required, and what keeps the gap short | 06 §7.1 |
| 8 | 11 §5.4 described the gate's session cookie value as "HMAC-SHA256 with a per-process random key" | Its actual form: `base64url(JSON{sub,name,aud,exp}) "." base64url(HMAC)`; opaque to everyone else | 11 §5.4 |
| 9 | 11 §7 listed the callback as "`POST /_zp/callback`" in the order of checks | The path alone selects the callback handler on a `user` route; another method gets its 405 | 11 §7 |
| 10 | Nothing said that reserved labels are checked on every change of a row, not only for new names | Stated, with the consequence now that `midway` is reserved | 00 §5.2; 13 §13.2.1 |
| 11 | `sign_in_url` was described only by its value | A gate must use it as given and must not build the path itself; the callback path, by contrast, is fixed by the coordinator's page | 11 §2.1, §4; 02 §8.3 |
| 12 | 05 §12.2 said an IPv6 exit route that can't be added is only reported and "the exit stays in use" | At `fded081` and `2b5e305` any exit route that can't be added kept the exit from being used. From v0.5.15 the v0.6.0-next sentence is true: an IPv6 route that can't be added is a warning (`exit_warning`), and only an IPv4 one keeps the exit from being used | 05 §12.2 step 3 |
| 13 | Inline notes and "Docs vs code" sections compared the code with design documents that described the old network | Checked again against the rewritten documents; notes that no longer apply were dropped or reworded, new differences added | each chapter's "Docs vs code" |

## 5. Interop hazards worth knowing first

Items 1–14 of the v0.6.0-next README (§5 there) still hold, except item 2 (versions; item 6
below) and item 8 (exit nodes; item 4 below). New or changed since v0.6.0-next:

1. **Upgrade coordinator and gate together across `29fee7c`.** A coordinator and a gate on
   different sides of that commit complete no sign-in to a `user` route, while public routes
   keep working, so the break is easy to miss (11 §9.1).
2. **`midway` is a reserved name now**, and the reference deployment names its gate node
   `midway`. A node enrolled under that name before the upgrade keeps running until its row is
   next changed, then every change is refused, its certificate renewal included; rename it
   (`master node rename`) when the coordinator is upgraded (00 §5.2; 05 §12.1).
3. **Changing `gate_domain`** takes a restart and comes with new certificates and new
   sessions. Point the new names at the gates first; until the coordinator restarts, routes are
   still published under the old domain although `master config show` already shows the new
   one (11 §2.4).
4. **A chosen exit holds by default** (replaces item 8 of v0.6.0-next). While the exit is
   unavailable the node's internet traffic is dropped, not sent directly, and names are looked
   up only through the tunnel; `--fallback` gives the earlier behaviour (05 §12.5, §12.6). A
   held choice makes a Linux daemon take the userspace datapath (12 §12.1.2); macOS can use an
   exit but not serve as one. No peer gets `0.0.0.0/0` any more; a v0.6.0-next client still
   gives it to its exit and still falls back (05 §12.7).
5. **Old gate cookies outlive the upgrade briefly.** `__Host-zp_*` cookies set before the
   upgrade are sent until they expire (at most 15 minutes); a v0.5.16 gate ignores them and
   keeps them from upstreams (11 §7, §9.1).
6. **Releases report a release version again** (replaces item 2 of v0.6.0-next): `v0.5.16`.
   Builds between tags report `vX.Y.Z-N-g<hash>`, which is not a release, so they are neither
   sent punch calls nor counted where a rule asks for "a release ≥ …" (00 §9.2).
7. **Punch calls are gated by version, not by a capability.** A client that reports a release
   ≥ `v0.5.16` is sent them and has to take them; one that cannot MUST NOT report such a
   version (07 §10.2).
8. **Relays refuse by default what old clients send**: no UDP binding for a session without
   `bind-check`, and "tickets name no relay; update the client" for an any-relay bundle. Both
   can be switched back in the relay's environment (08 §9.1).
9. **`enroll/poll` can answer 429.** Polling at `interval` stays below the limit; a client or
   relay that takes 429 for a refusal gives up an enrollment that would have succeeded
   (02 §4.4; 08 §2.1).
10. **Names like top-level domains are refused for new nodes**, relays excepted; nodes that
    have one keep it. The list is a snapshot built into the coordinator, so two builds can
    disagree about a new top-level domain (00 §5.7).
11. **A rename revokes at once.** The node's unexpired node and service certificates are
    revoked in the same commit, its FQDN and DNS record change, the gate drops the upstream
    connections of its routes, and SSH host certificates under the old name stop being issued
    (01 §7.1; 09 §3.6; 11 §2.5).
12. **The old network shares the release keys and the version order.** Nothing in a manifest
    names the network, and `v0.5.16` orders above every `v0.5.14` and earlier. A client of the
    old network that is offered `v0.5.16` installs it and ends up unenrolled (10 §6.3).
13. **Hardware keys.** Under `hardware_keys = enforce` a superadmin or admin who signs in
    with a key that is not a hardware key of an approved model gets 403, and so do that key's
    SSH approvals. An upgraded store is set to `enforce` only where that locks out nobody who
    can sign in today (02 §6.12; 09 §4.2.2).
14. **SSH approvals are per key and requester.** An approval answers only the request it was
    made for; a client that sends no `requester` shares one bound of pending approvals per
    node (09 §4.2.3, §8.1).

## 6. Scope limits

- v0.5.14 and earlier (the old network) are not specified here; see the v0.6.0-next README
  §4.3 for what fails against them, and [`../v0.5.12/`](../v0.5.12/) and earlier for their own
  contracts.
- `midway` itself is described only as far as client and coordinator must serve it, plus its
  request handling where it affects them (11).
- The web UI's HTML/CSS and the styled terminal output are informative; the web routes,
  cookies and WebAuthn ceremonies are normative (02 §8).
- Nothing here was observed on the live network: no node of it was contacted for this
  contract, and no mixed pair of versions was run. Statements about mixed pairs (§4.3) follow
  from the releases' code and upstream's tests; statements about the reference deployment
  come from `deploy/next/` and the release scripts.
- The vectors were generated and checked against the upstream packages at the tag, on
  darwin/arm64 only.
- Example addresses in maps, filter vectors and SSH examples are private ranges taken from
  upstream tests (`10.96.0.0/12` and its subnets) or documentation ranges; they do not
  describe any deployment.
- Citations were carried from `2b5e305` to `v0.5.16` by git's diff hunks, renames included.
  Those whose lines a hunk touched were read again, the sections this release rewrote were
  cited afresh, and every `path:LINE` resolves within its file at the tag. Citations in
  sections this release did not touch stay as carried from v0.6.0-next; they were not read
  again.
