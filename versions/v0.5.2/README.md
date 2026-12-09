<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.2 — interface contract

This directory specifies every externally observable interface of subspace **v0.5.2**: wire
formats, HTTP APIs, cryptographic protocols, certificate profiles, timers, local interfaces and
the behavior each component must exhibit so that an independently built client, coordinator or
relay interoperates with the real v0.5.2 implementations of the other two.

v0.5.2 ends the *sync storm* of earlier releases and restyles two CLI commands, on top of
[v0.5.1](../v0.5.1/README.md). The coordinator stores each node's peer observations sorted, so
the same observations reported in another order are no longer a change that wakes every node
with a new map, and it paces the maps it sends to any one node. The client reports its
observations sorted, no longer deadlocks on the userspace datapath, and prints `status` and
`peers` styled when standard output is a terminal. No wire format changes: v0.5.2 and v0.5.1
components interoperate in every combination. §4 lists what changed; for earlier changes see
[v0.5.1](../v0.5.1/README.md#4-changes-since-v050) and the versions before it.

**Release status:** client published (signed manifest, `created` 2026-11-23T18:53:28Z).
**No v0.5.2 coordinator was ever deployed.** From 2026-11-23 17:50:29Z, an hour before the
client release existed, the coordinator ran a build of upstream commit `1873261` (the
sync-storm fix, one of the commits of v0.5.2) under the version string
`v0.5.1+syncfix.1873261`; until then it ran v0.5.1. The commits between `1873261` and the
release commit touch only `client/cmd/subspace`, so that build is the v0.5.2 coordinator in
everything but the version it prints: the coordinator half of the fix (sorted observations,
map pacing; 03 §5.3, §5.4) was live before any v0.5.2 client was. The relays were not
redeployed (they stayed on v0.3.0).

## 1. Release identity

| Item | Value |
|---|---|
| Version string | `v0.5.2` (linked into `core.Version`); the coordinator that was deployed prints `v0.5.1+syncfix.1873261` |
| Upstream commit | `c439d83` ("Merge pull request #23 from team-mirae/cli-native-colors"); deployed coordinator: `1873261` ("coord: reordered observations are not a change; pace maps per node (sync storm)") |
| Released | 2026-11-23: signed client manifest (Ed25519 + ML-DSA-65, `created` 18:53:28Z), see [10](10-release-and-update.md). Coordinator: the `1873261` build, serving from 17:50:29Z |
| Toolchain | Go 1.27.4, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.2"` (the deployed coordinator: the same with `core.Version=v0.5.1+syncfix.1873261`) |
| Git tag | none (the latest upstream tag is `v0.1.4`) |

Reproducibility was verified: building commit `c439d83` with the flags above gives `subspace`
binaries byte-identical to the signed release. Building commit `1873261` with
`core.Version=v0.5.1+syncfix.1873261` gives the hash recorded for the coordinator that ran,
and building that same commit with `core.Version=v0.5.2` gives the v0.5.2 `hyperspace`
binary below bit for bit.

| Binary | Platform | SHA-256 | Deployed |
|---|---|---|---|
| `subspace` | darwin/arm64 | `21ee35fe593d375d2af60595a9d9af467d2733338da41e6c1cbb1db8215cac0c` | signed release |
| `subspace` | linux/amd64 | `4df0317cb03a69a32ec458d18149cd336a8b243172541f8bec80a856e348d396` | signed release |
| `subspace` | linux/arm64 | `55e86dc05f492042ce89a86415253aef714863100c55320eef1da1d4878928a7` | signed release |
| `hyperspace` (v0.5.2) | linux/amd64 | `d95ec43ec97871f71dde6cbd1592a2789cbbf6009e77f9aa3ef7417a692d99b2` | no |
| `hyperspace` (v0.5.2) | linux/arm64 | `87988909ce647facde51b2efbdad5a7279ffb37e474539b3dd1e54b58918adc8` | no: never deployed |
| `hyperspace` (`v0.5.1+syncfix.1873261`, commit `1873261`) | linux/arm64 | `49010769c7e9739a521bdec191842dde639ccd5ac7cee5c968e1e4b9bbb29ecf` | **yes**: the coordinator from 2026-11-23 17:50:29Z |
| `relay` | linux/amd64 | `1efb8f80befd3b31affd14bda005ec81c6c05dd12c57a1f96d6b8e98aae087d2` | no (relays stayed on v0.3.0) |
| `relay` | linux/arm64 | `635824d10edb899df7eb2ec7b0793bc03392fdfa457e4a6e1aaa13848fb60e0b` | no (relays stayed on v0.3.0) |

Only the `subspace` binaries are in the signed update manifest; `hyperspace` and `relay` are
deployed by hand. The `hyperspace` and `relay` hashes are builds of the commit named, with
the flags above.

## 2. Documents

| # | Document | Contents |
|---|---|---|
| 00 | [Overview](00-overview.md) | Architecture, trust model, key inventory, naming, identifiers, wire encoding conventions, HTTP conventions, version gates |
| 01 | [PKI](01-pki.md) | CA hierarchy, every certificate profile (incl. the coordinator mesh TLS certificate), every TLS connection, coordinator fingerprint, revocation, non-X.509 signing keys, key sealing |
| 02 | [Enrollment and web](02-enrollment-and-web.md) | Device-code enrollment (typed code, fingerprint), WebAuthn relying party, sessions, registration links, rate limits, full web HTTP surface |
| 03 | [Node API](03-node-api.md) | Every node-facing `/api/v1` endpoint, SNI and mesh-only mode, per-node rate limits, sync long-poll, renewal, service certificates, client sync loop |
| 04 | [Network map and policy](04-netmap-and-policy.md) | How the coordinator builds each node's map; how the client applies it: map ordering, peers, packet filter, mesh DNS (incl. overrides of outside names) |
| 05 | [Datapath](05-datapath.md) | WireGuard conformance, interface, ports, peers, roaming, PSK installation, kernel vs userspace and the NAT default |
| 06 | [PQ PSK exchange](06-pq-psk.md) | ML-KEM-768 PSK exchange v1/v2, authenticated Init (InitAuth), byte layouts, key schedule, "SQ" UDP framing, engine timers, test vectors |
| 07 | [Relay protocol](07-relay-protocol.md) | `relayproto` v2 frames and MACs, node↔relay TLS and UDP, replay windows, tickets, caps and limits, authenticated hole punching, client path selection |
| 08 | [Relay ↔ coordinator](08-relay-coordinator.md) | Relay tranche, relay enrollment, `/api/v1/relay/sync`, ticket key, denylist, revoked serials, relay state and CLI |
| 09 | [SSH](09-ssh.md) | SSH CAs, target- and source-bound user certificates, forwarding policy, host certificates, touch approval, managed sshd, `subspace ssh` |
| 10 | [Release and update](10-release-and-update.md) | Signed manifest, compiled-in release keys, update endpoints and flow, downgrade refusal |
| 11 | [zeropoint](11-zeropoint.md) | Gate config, gate-only socket, assertions, `/zp/authorize`, the daemon `gate` call |
| 12 | [Local interfaces](12-local-interfaces.md) | CLIs of all three binaries (incl. `ping`, `evict-ssh`), daemon control socket and its authorization, state files, service units |
| 13 | [Coordinator internals](13-coordinator-internals.md) | Data model, store and journal, `init`, migrations, admin commands, KEK, ACME, background jobs, IP allocation |
| — | [vectors/pqpsk](vectors/pqpsk/) | Deterministic PQ PSK test-vector generator (v1, v2, InitAuth) and expected output |
| — | [vectors/relayproto](vectors/relayproto/) | Independent builder for every `relayproto` v2 frame and the punch key, checked against upstream |
| — | [vectors/release](vectors/release/) | The real signed v0.5.2 manifest and both signatures |

## 3. What to read to build one component

All three: **00, 01** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps) |
| **Coordinator** (`hyperspace`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (version selection) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real v0.5.2 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`) differ from what v0.5.2 does; this contract follows
the code. Mixed-version behavior toward v0.2.x components is in each chapter's interop notes and
in the new sections 09 §8, 11 §9 and 12 §12.2.7.

## 4. Changes since v0.5.1

| Component | Change | Where |
|---|---|---|
| Coordinator | The observations a node reports on sync are stored sorted (by peer, then address and port). The same observations in another order are no longer a live-state change, so they raise no map version and wake no long-poll; the candidates built from them no longer depend on the order reported | 03 §5.3; 04 §6.1, §6.2 |
| Coordinator | Maps sent to one node are paced: 30 at once, then one per 3 s. A sync that is due a map beyond that is held back once, for at most 3 s, and then answered; it is never refused (no 429) | 03 §3.1, §5.4; 13 §13.9 |
| Client | `observed` is sent sorted (by peer, then address and port) | 03 §5.2 |
| Client | Userspace datapath: a deadlock between a session rekey and a read of the peer statistics, which hung the daemon until it was restarted, is fixed. Internal locking only; nothing on the wire | 05 §8.1 |
| Client | `status` and `peers` (and the status block `up`, `down` and `logout` print) are styled when stdout is a terminal: ANSI colors, one fact per row, a narrower peers table with live peers first; `NO_COLOR`, `TERM=dumb` and non-UTF-8 locales are honoured. Output to a pipe or file and `--json` are unchanged | 12 §12.1.5 |

**Mixed deployments.** Nothing has to be upgraded in a particular order, and nothing on the
wire changed. A v0.5.2 coordinator (or the `1873261` build) stops the storm for every client
version, since it no longer depends on the order a client reports in; its pacing delays a
sync by at most 3 s, which every client tolerates (the long poll already takes up to 55 s).
A v0.5.2 client against a v0.5.1 or older coordinator no longer triggers the storm itself,
but older clients in the same mesh still do, and that coordinator paces nothing. The CLI
change is local to a node; a v0.5.2 CLI and a v0.5.1 daemon (or the reverse) work together,
the `Status` object being unchanged. The store is unchanged: v0.5.1 and v0.5.2 coordinators
open each other's stores (rollback further back as in
[v0.5.1](../v0.5.1/README.md#4-changes-since-v050)).

## 5. Interop hazards worth knowing first

These are collected from the chapters; each is detailed where cited.

1. **Upgrade the coordinator first.** v0.3.x and later clients and relays can't complete TLS with a
   coordinator that doesn't serve the mesh certificate (v0.2.x): no 401, they just fail closed
   after the 24 h lease. A v0.3.x or later client release published on a v0.2.x coordinator installs and
   then cuts the node off, with no way to fetch a rollback (01 §5, 03 §2.1, 08 §4.6).
2. **`relayproto` v1 and v2 don't interoperate, silently.** Registration (JSON over TLS) still
   succeeds, so a relay of the other generation counts as usable, but every frame is ignored;
   relaying and hole punching between v0.2.x and v0.3.x or later don't work, and the coordinator doesn't
   filter relays by version (07 §13).
3. **PQ needs clocks within 2 minutes** between v0.3.x peers (InitAuth), and a peer wrongly shown
   as ≥ v0.3.0 (or a v0.2.x `dev` build) can't complete PQ with v0.3.x or later (06 §7.2, §7.5).
4. **Coordinator clock stepping back.** Clients refuse maps issued earlier than the one they
   hold until the clock catches up or the lease expires; v0.4.0 and later retry with the error
   backoff (v0.3.3 retried at once). A clock that ran ahead and was corrected is recovered from at once
   (04 §10, 03 §5.6).
5. **Byte-exact JSON for signatures** (unchanged): the enrollment signature covers Go's
   `encoding/json` re-encoding of the request (02 §3, 00 §7).
6. **Leases are not refreshed on an idle mesh** (unchanged): after 24 h with no change, clients
   fail closed until the next map arrives (03 §6).
7. **Mesh IPv6 is not in use, now strictly**: no IPv6 mesh address is allocated, and the v0.3.x and later
   filter drops anything new not addressed to `mesh_ip4` (04 §13, 05 §5.2).
8. **Expired node certificates fail the TLS handshake** (unchanged), so a node offline for more
   than 7 days can't renew and must re-enroll (01 §5, 03 §7).
9. **Relays lose the coordinator after their first certificate renewal** (still not fixed): the
   pooled TLS connection keeps presenting the retired certificate until the relay restarts
   (08 §4.6).
10. **Deleted nodes' certificates** (fixed in v0.4.0): they stay in `revoked_serials` until they
    expire. A v0.3.x coordinator left them out (01 §7).
11. **A plain renewal doesn't revoke the superseded certificate** for relays and zeropoint, by
    design: it has the same key, identity and name (03 §7). A renewal after a rename does
    (v0.4.1).
12. **Plain-login SSH certificates** still open every legacy host in the tranche while any
    pre-v0.3.0 node or old `setup-host` drop-in remains, and right after a coordinator restart
    (09 §3.1.1, §8).
13. **Group members lose commands**: `logout`, enrolling `up`, `cert issue`, `ssh server on/off`
    and installing an update now need root, judged by peer credentials (12 §12.2.1).
14. **Docker-published host ports** are unreachable over the mesh on the kernel datapath (no new
    forwarding) but reachable on userspace (04 §13, 05 §9).
15. **Invalid search domains** (fixed in v0.4.0) are dropped instead of disabling mesh DNS; v0.3.x
    clients refuse the whole installation (04 §14.2).
16. **Fixed since v0.2.1**: IPv4 hole punching on the userspace datapath now completes (07 §10);
    map versions after a coordinator restart (fixed in v0.2.1) stay fixed.
17. **Updating a node not run under systemd from v0.4.1 or earlier hangs while an inbound session
    to the built-in sshd is open** (fixed in v0.4.2, but the old daemon performs the update; see the [v0.4.2 contract](../v0.4.2/README.md#4-changes-since-v041)).
18. **All DNS goes through the stub by default** once a node runs v0.5.0 or later against a
    v0.5.0 or later coordinator: names are sent to Google, then Cloudflare, before the network's own
    resolvers. `hyperspace dns upstream off` restores per-device resolvers (04 §14.3).
19. **`hyperspace dns` names mean something else than in v0.5.0**: `dns set ad.example.com …`
    made `ad.example.com.<mesh_domain>` there and overrides the real `ad.example.com` (and
    everything under it) since v0.5.1; an outside name whose last label is a tranche name is
    still taken as relative unless written with a trailing dot (13 §13.6.11).
20. **Overrides are not uniform across a mesh**: clients before v0.5.1 ignore them, and a
    v0.5.1 or later client applies them only to queries that reach its stub (all queries with
    `dns_upstreams` or the resolv.conf method; otherwise mesh names only, so none)
    (04 §14.1).
21. **Rolling the coordinator back to v0.5.0 with overrides stored** leaves them live and
    out of reach of v0.5.0's `hyperspace dns` commands; delete them first (13 §13.5).
22. **Sync storm on coordinators up to v0.5.1** (fixed in v0.5.2): every client up to v0.5.1
    with two or more live peers reports its observations in a random order, such a
    coordinator counts each reordering as a change, and every change sends every node a
    newly signed map, after which each node syncs again. Upgrading the coordinator ends it
    for all clients; upgrading clients alone does not (03 §5.2, §5.3).
23. **Userspace-datapath nodes up to v0.5.1 can hang** (fixed in v0.5.2): the daemon stops
    forwarding, syncing and answering its control socket until restarted (05 §8.1).
24. **`subspace status` and `subspace peers` look different on a terminal** since v0.5.2, and
    a character device such as `/dev/null` counts as one. Anything that reads them must use
    a pipe or, better, `--json` (12 §12.1.5).

## 6. Scope limits

- v0.1.x and v0.2.x client and coordinator internals are not specified; only v0.5.2's behavior
  toward them.
- `zeropoint` itself is described only as far as client and coordinator must serve it, plus the
  behavior changes that affect them.
- The web UI's HTML/CSS is informative; its routes, cookies, and WebAuthn ceremonies are normative
  (02 §8).
