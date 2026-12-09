<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.4 — interface contract

This directory specifies every externally observable interface of subspace **v0.5.4**: wire
formats, HTTP APIs, cryptographic protocols, certificate profiles, timers, local interfaces and
the behavior each component must exhibit so that an independently built client, coordinator or
relay interoperates with the real v0.5.4 implementations of the other two.

v0.5.4 is a security release on top of [v0.5.3](../v0.5.3/README.md) with five changes, none
of which alters a message or file format another component reads. The relay protocol's replay
window no longer loops forever on frame counter 2⁶⁴−1, which let one registered node stop a
relay and let a relay stop a client. In the PQ exchange, two exchanges that cross now end with
one PSK at both ends, and a peer whose client version is unknown or not a release gets the
current exchange with authenticated Inits instead of v1. The userspace packet filter admits
ICMP only as the answer to what the node sent, and keeps its connections across a daemon
restart. The CLI tells a socket it may not open from a daemon that is not running. All of it
is compatible on the wire with v0.3.0 – v0.5.3 peers, with the limits listed under §4
(Mixed deployments). §4 lists what changed; for earlier changes see
[v0.5.3](../v0.5.3/README.md#4-changes-since-v052) and the versions before it.

**Release status:** client published (signed manifest, `created` 2026-11-23T20:26:30Z), and
both relays replaced with the v0.5.4 build: relay `aws` (linux/arm64) serving from
2026-11-23 20:30:18Z, relay `cafe24` (linux/amd64) from 20:30:49Z; until then they had run
v0.3.0. No v0.5.4 coordinator was deployed: the coordinator kept running the build of commit
`1873261` under the version string `v0.5.1+syncfix.1873261` (deployed 2026-11-23 17:50:29Z;
see the [v0.5.2 release status](../v0.5.2/README.md)), whose coordinator code is that of
v0.5.2, v0.5.3 and v0.5.4.

## 1. Release identity

| Item | Value |
|---|---|
| Version string | `v0.5.4` (linked into `core.Version`); the coordinator in service prints `v0.5.1+syncfix.1873261` |
| Upstream commit | `7ba3c31` ("Merge pull request #27 from team-mirae/security-fixes-1") |
| Released | 2026-11-23: signed client manifest (Ed25519 + ML-DSA-65, `created` 20:26:30Z), see [10](10-release-and-update.md); relays serving from 20:30:18Z (`aws`) and 20:30:49Z (`cafe24`). Coordinator: not deployed at this version |
| Toolchain | Go 1.27.4, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.4"` |
| Git tag | none (the latest upstream tag is `v0.1.4`) |

Reproducibility was verified: building commit `7ba3c31` with the flags above gives `subspace`
binaries byte-identical to the signed release, and the binary deployed on the linux/arm64
relay equals the `relay` build below. No `hyperspace` binary of this release was deployed.

| Binary | Platform | SHA-256 | Deployed |
|---|---|---|---|
| `subspace` | darwin/arm64 | `4685e88ee91f40a6351796c09536224021cabb9ba9beb54275d37596b9e7476b` | signed release |
| `subspace` | linux/amd64 | `c855be7feb96714cbd39f2501f128121f86688fbbe3c4bdaa63b7cddae044d6e` | signed release |
| `subspace` | linux/arm64 | `9ac151de2c1a2e07673477cfd35c1a67d6bf1e3dfa5bbddb630465094dbb3905` | signed release |
| `hyperspace` | linux/amd64 | `9bb7aac511ea0a819448d48bde5dac1aca7aaf4bdd3ee4b5d82a48fef282495f` | no |
| `hyperspace` | linux/arm64 | `b1367d033fd20082bef1a334b896065eb7fb5521b4967b49042bf6c5c1714ce6` | no: the coordinator stayed on the `1873261` build (`49010769c7e9739a521bdec191842dde639ccd5ac7cee5c968e1e4b9bbb29ecf`, [v0.5.2](../v0.5.2/README.md)) |
| `relay` | linux/amd64 | `3d43f64d79c71dcbcf29fa9103088ec5586a0c50a3bc99e56d365874af223d73` | yes: relay `cafe24`, from 2026-11-23 20:30:49Z (the release facts record no hash comparison for this host) |
| `relay` | linux/arm64 | `907cc472a011aa5bd7a40c849f2e05b8b6785295920afef6f5e79ea544a485e5` | yes: relay `aws`, from 2026-11-23 20:30:18Z; the deployed binary's hash equals this build's |

Only the `subspace` binaries are in the signed update manifest; `hyperspace` and `relay` are
deployed by hand. The `hyperspace` and `relay` hashes are builds of the release commit with
the flags above.

## 2. Documents

| # | Document | Contents |
|---|---|---|
| 00 | [Overview](00-overview.md) | Architecture, trust model, key inventory, naming, identifiers, wire encoding conventions, HTTP conventions, version gates |
| 01 | [PKI](01-pki.md) | CA hierarchy, every certificate profile (incl. the coordinator mesh TLS certificate), every TLS connection, coordinator fingerprint, revocation, non-X.509 signing keys, key sealing |
| 02 | [Enrollment and web](02-enrollment-and-web.md) | Device-code enrollment (typed code, fingerprint), WebAuthn relying party, sessions, registration links, rate limits, full web HTTP surface |
| 03 | [Node API](03-node-api.md) | Every node-facing `/api/v1` endpoint, SNI and mesh-only mode, per-node rate limits, sync long-poll, renewal, service certificates, client sync loop |
| 04 | [Network map and policy](04-netmap-and-policy.md) | How the coordinator builds each node's map; how the client applies it: map ordering, peers, packet filter (incl. ICMP and the userspace flow table kept across a daemon restart), mesh DNS (incl. overrides of outside names) |
| 05 | [Datapath](05-datapath.md) | WireGuard conformance, interface, ports, peers, roaming, PSK installation, kernel vs userspace and the NAT default |
| 06 | [PQ PSK exchange](06-pq-psk.md) | ML-KEM-768 PSK exchange v1/v2, authenticated Init (InitAuth), byte layouts, key schedule, "SQ" UDP framing, version selection, engine timers, the rules for crossing exchanges, test vectors |
| 07 | [Relay protocol](07-relay-protocol.md) | `relayproto` v2 frames and MACs, node↔relay TLS and UDP, replay windows, tickets, caps and limits, authenticated hole punching, client path selection |
| 08 | [Relay ↔ coordinator](08-relay-coordinator.md) | Relay tranche, relay enrollment, `/api/v1/relay/sync`, ticket key, denylist, revoked serials, relay state and CLI |
| 09 | [SSH](09-ssh.md) | SSH CAs, target- and source-bound user certificates, forwarding policy, host certificates, touch approval, managed sshd, `subspace ssh` |
| 10 | [Release and update](10-release-and-update.md) | Signed manifest, compiled-in release keys, update endpoints and flow, downgrade refusal |
| 11 | [zeropoint](11-zeropoint.md) | Gate config, gate-only socket, assertions, `/zp/authorize`, the daemon `gate` call |
| 12 | [Local interfaces](12-local-interfaces.md) | CLIs of all three binaries (incl. `ping`, `evict-ssh`), daemon control socket and its authorization, state files, service units |
| 13 | [Coordinator internals](13-coordinator-internals.md) | Data model, store and journal, `init`, migrations, admin commands, KEK, ACME, background jobs, IP allocation |
| — | [vectors/pqpsk](vectors/pqpsk/) | Deterministic PQ PSK test-vector generator (v1, v2, InitAuth) and expected output |
| — | [vectors/relayproto](vectors/relayproto/) | Independent builder for every `relayproto` v2 frame and the punch key, checked against upstream |
| — | [vectors/release](vectors/release/) | The real signed v0.5.4 manifest and both signatures |

## 3. What to read to build one component

All three: **00, 01** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps) |
| **Coordinator** (`hyperspace`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (version selection) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real v0.5.4 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`) differ from what v0.5.4 does; this contract follows
the code. Mixed-version behavior toward v0.2.x components is in each chapter's interop notes and
in the new sections 09 §8, 11 §9 and 12 §12.2.7.

## 4. Changes since v0.5.3

| Component | Change | Where |
|---|---|---|
| Relay, client | `relayproto` replay window: counter 2⁶⁴−1 is handled like any other. Up to v0.5.3 a MAC-valid frame with that counter, following one within 1023 below it, made the receiver loop forever: a relay stopped serving every node, a client stopped reading its socket. No frame changed | 07 §3.12, §12, §13 |
| Client | PQ exchange form by peer version: a `client_version` that is empty (unknown) or not `vX.Y.Z` now gets the current exchange (v2 with authenticated Inits). v1 is used only toward a release below v0.2.0 and unauthenticated Inits only toward a release below v0.3.0. Up to v0.5.3 every such value except `dev` got v1 | 06 §7.2; 04 §12.2; 00 §9 |
| Client | PQ exchange, crossing exchanges: the lower WireGuard key's exchange wins for as long as it is in flight (Init sent, or InitConf sent and not yet acknowledged): that side answers neither the peer's Init2 nor its InitConf meanwhile; accepting an InitConf discards one's own unfinished exchange in either state; accepting an Ack discards the Inits answered meanwhile. Up to v0.5.3 both exchanges could complete in a different order at each end, leaving different PSKs until the next rotation. No message changed | 06 §7.3–§7.5, §7.7, §8 |
| Client | Userspace filter, ICMP: only an echo request the node sends opens an ICMP flow, and only the echo reply with the same identifier returns on it; ICMP errors pass only when they quote a packet sent to the error's sender on a live flow; no other ICMP type is tracked or admitted. Up to v0.5.3 any ICMP the node sent, including an automatic port-unreachable, let that peer send any ICMP type with the same bytes 4–5 for 30 s, and ICMP errors were otherwise dropped | 04 §13.1, §13.2, §13.3 |
| Client | Userspace filter, restart: the flow table is saved to `flows.json` in the state directory when the datapath closes and taken over by the next daemon process (read once and deleted; ignored when older than 2 minutes; removed by `down` and `logout`). Restored flows that the remote side opened pass nothing until the current rules have judged them; flows to an address that is no longer local are dropped; every flow keeps its expiry. The kernel datapath is unchanged | 04 §13.1, §13.4; 05 §9, §11; 12 §12.1.2, §12.1.4, §12.2.4, §12.5.1; 10 §6.2 |
| Client | CLI: a user who may not open the daemon socket gets `no permission to talk to the subspace daemon: run this with sudo, or add your user to the subspace group` (`admin` on macOS); every other connect failure gets `cannot reach the subspace daemon (is it running?)`. Up to v0.5.3 both gave `cannot reach the subspace daemon (is it running? are you in the subspace group?)` | 12 §12.2.2 |

**Mixed deployments.** Nothing has to be upgraded in a particular order, and v0.5.4 nodes and
relays work with v0.3.0 – v0.5.3 ones in every combination. What an operator should know:

- *Relays.* A relay before v0.5.4 can be stopped by any node registered with it, and a client
  before v0.5.4 by a relay it is registered with, by sending counter 2⁶⁴−1 (07 §3.12).
  Upgrading a relay protects that relay whatever its clients run; upgrading a client protects
  that client whatever its relays run. Clients that number their frames normally never send
  that counter, so old and new interoperate. Upstream replaced both of its relays (v0.3.0
  until then) with the v0.5.4 build.
- *PQ, unknown versions.* Two v0.5.4 nodes complete the exchange without waiting for the map
  to show each other's version. A v0.5.4 node and a v0.3.0 – v0.5.3 node also complete it,
  at once if the older node's map shows the v0.5.4 node's version or the v0.5.4 node holds the
  lower key, otherwise once that map does. A v0.5.4 node completes **no** exchange with a peer
  on a release before v0.3.0 while its own map does not show that peer's version (after a
  coordinator restart, until the peer syncs), and never with a pre-v0.3.0 build that reports
  a non-release version (06 §7.2). A third-party client that reports a non-release version
  must implement InitAuth.
- *PQ, crossing exchanges.* The new rules bind each side by itself. Between a v0.5.4 node
  and an older one they always give one PSK when the older node holds the higher key; when
  it holds the lower key the old race can still leave different PSKs until the next rotation
  (06 §7.3).
- *Filter.* Both filter changes are local to a v0.5.4 userspace-datapath node. Peers of such
  a node lose nothing they were entitled to: echo replies to its pings and errors about its
  packets still pass. What stops is ICMP into the node that no rule allowed (04 §13.1).
- *Restart.* The flow table is written by the daemon that stops and read by the one that
  starts, so connections survive a restart only when both are v0.5.4 or later. The update
  that installs v0.5.4 is performed by the old daemon and still cuts them (10 §6.2).
- *CLI.* The control socket is unchanged; a v0.5.3 CLI works with a v0.5.4 daemon and the
  reverse. The new texts come from the CLI.
- Coordinator code is unchanged from v0.5.2 (the deployed coordinator build of commit
  `1873261` has the same code).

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
3. **PQ needs clocks within 2 minutes** between v0.3.x and later peers (InitAuth), and a peer
   that cannot parse InitAuth gets nothing else from a node that does not know better: a
   pre-v0.3.0 peer wrongly shown as ≥ v0.3.0 can't complete PQ with v0.3.x or later, and since
   v0.5.4 neither can one whose version the map does not show, or shows as anything but a
   `vX.Y.Z` release (any pre-v0.3.0 `dev` or git-describe build, permanently). v0.2.1 – v0.5.3
   nodes did the opposite with an unknown version and offered v1 (06 §7.2, §7.5).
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
25. **`subspace update` over mesh SSH closes that SSH session** (new in v0.5.3): after the
    result line the CLI ends the session's sshd with SIGTERM. Wrappers must read the outcome
    from the output, not from how the connection ends. Up to v0.5.2 the session hung
    instead, and it still does during the update that installs v0.5.3, which the old CLI
    performs (12 §12.1.10). On a userspace-datapath node the SSH client sees that close only
    when the daemon being replaced is v0.5.4 or later: by upstream's account its side still
    hung with a v0.5.3 daemon, whose restart dropped the client's packets (commit 162fc3a).
26. **Relays and clients up to v0.5.3 can be stopped with one frame counter** (fixed in
    v0.5.4): a MAC-valid `relayproto` UDP frame with counter 2⁶⁴−1, sent after one within 1023
    below it, makes the receiver loop forever. Any registered node can do it to a relay, and
    a relay to its clients; only a restart recovers. A sender MUST NOT use that counter
    toward older peers (07 §3.12).
27. **Crossing PQ exchanges need the exact tie-break** (changed in v0.5.4): an
    implementation that lets the lower-key side answer an Init or accept an InitConf while
    its own exchange is in flight, or that keeps its own exchange after accepting the peer's
    InitConf, can end established with a PSK its peer does not hold, with no traffic until the
    next rotation. v0.5.3 and earlier have this race among themselves (06 §7.3).
28. **Userspace nodes up to v0.5.3 let ICMP in after sending any** (fixed in v0.5.4): a ping
    to a peer, or an automatic port-unreachable, opened that peer a 30 s window for echo
    requests, timestamp requests and forged ICMP errors without any rule. From v0.5.4 nothing
    but the matching echo reply and errors about the node's own packets comes back
    (04 §13.1, §13.2).
29. **Connections survive a daemon restart only on v0.5.4 and later** (userspace datapath),
    and only within 2 minutes: the table is carried in `<state>/flows.json`, and `down` and
    `logout` discard it. WireGuard sessions and PQ PSKs are not carried, so traffic resumes
    after a new exchange and handshake (04 §13.4).
30. **The CLI's "cannot reach the daemon" text changed** (v0.5.4), and a permission failure now
    has its own text naming the group. Scripts that matched the old message need both
    (12 §12.2.2).

## 6. Scope limits

- v0.1.x and v0.2.x client and coordinator internals are not specified; only v0.5.4's behavior
  toward them.
- `zeropoint` itself is described only as far as client and coordinator must serve it, plus the
  behavior changes that affect them.
- The web UI's HTML/CSS is informative; its routes, cookies, and WebAuthn ceremonies are normative
  (02 §8).
