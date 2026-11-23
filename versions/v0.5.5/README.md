<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.5 — interface contract

This directory specifies every externally observable interface of subspace **v0.5.5**: wire
formats, HTTP APIs, cryptographic protocols, certificate profiles, timers, local interfaces and
the behavior each component must exhibit so that an independently built client, coordinator or
relay interoperates with the real v0.5.5 implementations of the other two.

v0.5.5 is a security release on top of [v0.5.4](../v0.5.4/README.md) with one change, and it
is a removal: the client no longer has the v1 PQ PSK exchange. v1 was the two-message
exchange of clients before v0.2.0, in which the responder installed a PSK on an Init nobody
had confirmed; v0.2.0 – v0.5.4 kept it for peers shown on such a release. A v0.5.5 node sends
no message of type 1 or 2 and drops both unread, and the two type numbers are retired. The
exchange that remains (Init2, Resp2, InitConf, Ack, with authenticated Inits) is unchanged in
every byte and rule, so toward every client from v0.2.0 on v0.5.5 is as compatible as v0.5.4
is. **It is not compatible with clients before v0.2.0**: they speak only v1, get no PSK from a
v0.5.5 node and exchange no traffic with it until they are updated. Relay and coordinator
code are unchanged from v0.5.4. §4 lists what changed; for earlier changes see
[v0.5.4](../v0.5.4/README.md#4-changes-since-v053) and the versions before it.

**Release status:** client published (signed manifest, `created` 2026-11-23T20:37:07Z).
Nothing else was deployed at this version. Both relays kept running the v0.5.4 build (relay
`aws` since 2026-11-23 20:30:18Z, relay `cafe24` since 20:30:49Z; see the
[v0.5.4 release status](../v0.5.4/README.md)), whose relay code is that of v0.5.5. The
coordinator kept running the build of commit `1873261` under the version string
`v0.5.1+syncfix.1873261` (deployed 2026-11-23 17:50:29Z; see the
[v0.5.2 release status](../v0.5.2/README.md)), whose coordinator code is that of v0.5.2 to
v0.5.5.

## 1. Release identity

| Item | Value |
|---|---|
| Version string | `v0.5.5` (linked into `core.Version`); the relays in service are the v0.5.4 build, and the coordinator in service prints `v0.5.1+syncfix.1873261` |
| Upstream commit | `583c9d5` ("Merge pull request #28 from team-mirae/pq-remove-v1") |
| Released | 2026-11-23: signed client manifest (Ed25519 + ML-DSA-65, `created` 20:37:07Z), see [10](10-release-and-update.md). Relays and coordinator: not deployed at this version |
| Toolchain | Go 1.27.4, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.5"` |
| Git tag | none (the latest upstream tag is `v0.1.4`) |

Reproducibility was verified: building commit `583c9d5` with the flags above gives `subspace`
binaries byte-identical to the signed release. No `hyperspace` and no `relay` binary of this
release was deployed.

| Binary | Platform | SHA-256 | Deployed |
|---|---|---|---|
| `subspace` | darwin/arm64 | `51947d1ef93a6683fc351a3ed306e77d0e0a5ae8f24163df707e5d83f6b78e31` | signed release |
| `subspace` | linux/amd64 | `12a70b4ed5de90342fb469b8c967f78baeb28c6b823eeab42c8df257a4be5bcb` | signed release |
| `subspace` | linux/arm64 | `e2d8d71ed80dad9ccc7f7a460f987c80cba70d42020beca4ec9d3a7ecd083862` | signed release |
| `hyperspace` | linux/amd64 | `b4c3864a610f0dd0153027423022a98f4e551122f067e8798155f9a4095512c4` | no |
| `hyperspace` | linux/arm64 | `ab6c98128e6c6ad6ef4b65abdf6a27f225ff7efa03276d41a3e0c4bcc4f52f4a` | no: the coordinator stayed on the `1873261` build (`49010769c7e9739a521bdec191842dde639ccd5ac7cee5c968e1e4b9bbb29ecf`, [v0.5.2](../v0.5.2/README.md)) |
| `relay` | linux/amd64 | `db54dd019a140f4f273c713c73039d879d45e5da87959d6ce6aef7259ef8e308` | no: relay `cafe24` stayed on the v0.5.4 build (`3d43f64d79c71dcbcf29fa9103088ec5586a0c50a3bc99e56d365874af223d73`, [v0.5.4](../v0.5.4/README.md)) |
| `relay` | linux/arm64 | `4f4a14d249843aab7cd25a41c6a650d18d2227a738098d54d7225a56aee83130` | no: relay `aws` stayed on the v0.5.4 build (`907cc472a011aa5bd7a40c849f2e05b8b6785295920afef6f5e79ea544a485e5`, [v0.5.4](../v0.5.4/README.md)) |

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
| 06 | [PQ PSK exchange](06-pq-psk.md) | ML-KEM-768 PSK exchange (Init2, Resp2, InitConf, Ack), authenticated Init (InitAuth), byte layouts, key schedule, "SQ" UDP framing, the retired v1 message types, Init form by peer version, engine timers, the rules for crossing exchanges, test vectors, which older clients still get a PSK |
| 07 | [Relay protocol](07-relay-protocol.md) | `relayproto` v2 frames and MACs, node↔relay TLS and UDP, replay windows, tickets, caps and limits, authenticated hole punching, client path selection |
| 08 | [Relay ↔ coordinator](08-relay-coordinator.md) | Relay tranche, relay enrollment, `/api/v1/relay/sync`, ticket key, denylist, revoked serials, relay state and CLI |
| 09 | [SSH](09-ssh.md) | SSH CAs, target- and source-bound user certificates, forwarding policy, host certificates, touch approval, managed sshd, `subspace ssh` |
| 10 | [Release and update](10-release-and-update.md) | Signed manifest, compiled-in release keys, update endpoints and flow, downgrade refusal |
| 11 | [zeropoint](11-zeropoint.md) | Gate config, gate-only socket, assertions, `/zp/authorize`, the daemon `gate` call |
| 12 | [Local interfaces](12-local-interfaces.md) | CLIs of all three binaries (incl. `ping`, `evict-ssh`), daemon control socket and its authorization, state files, service units |
| 13 | [Coordinator internals](13-coordinator-internals.md) | Data model, store and journal, `init`, migrations, admin commands, KEK, ACME, background jobs, IP allocation |
| — | [vectors/pqpsk](vectors/pqpsk/) | Deterministic PQ PSK test-vector generator (the exchange, InitAuth, refusal of the retired v1 types) and expected output |
| — | [vectors/relayproto](vectors/relayproto/) | Independent builder for every `relayproto` v2 frame and the punch key, checked against upstream |
| — | [vectors/release](vectors/release/) | The real signed v0.5.5 manifest and both signatures |

## 3. What to read to build one component

All three: **00, 01** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps) |
| **Coordinator** (`hyperspace`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (what clients do with `client_version`) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real v0.5.5 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`) differ from what v0.5.5 does; this contract follows
the code. Mixed-version behavior toward v0.2.x components is in each chapter's interop notes and
in the new sections 09 §8, 11 §9 and 12 §12.2.7.

## 4. Changes since v0.5.4

| Component | Change | Where |
|---|---|---|
| Client | **The v1 PQ PSK exchange is removed.** Message types 1 (the v1 Init) and 2 (the v1 Resp) are retired and not to be reused. A node sends neither and drops both in reassembly, unread: no answer, no PSK installed or changed, no log line. The remaining exchange (Init2, Resp2, InitConf, Ack, and the InitAuth wrapper) is unchanged: messages, key schedule, framing, timers, tie-break. Up to v0.5.4 a node spoke v1 with a peer its map showed on a release below v0.2.0 | 06 §1, §3, §3.5, §6.2, §7.5, §7.7, §8, §10 |
| Client | A peer's `client_version` selects one thing only: whether Inits are authenticated (cut-off v0.3.0; unknown and non-release versions count as current, as in v0.5.4). The second gate (cut-off v0.2.0, v1 below it) is gone; a peer shown on a release below v0.2.0 is offered the one exchange, with unauthenticated Inits | 06 §7.2; 04 §12.2; 00 §9; 03 §9 |
| Client | Consequence: a v0.5.5 node and a client before v0.2.0 have no PQ PSK and exchange no traffic | 06 §10.2; 00 §9; 07 §13; 09 §8 |
| Contract | `vectors/pqpsk`: the generator called upstream's v1 API, which no longer exists. It now covers the remaining exchange and checks that the retired types are refused; there is no v1 vector any more, and every remaining line of `expected-output.txt` is byte-identical to v0.5.4's | 06 §9 |

Upstream's `docs/spec.md` §2 was updated with the release and now states the removal
(06 §11).

**Mixed deployments.** Only clients change, and among nodes on v0.2.0 or later nothing has to
be upgraded in a particular order: toward each of them a v0.5.5 node sends and accepts
exactly what a v0.5.4 node does. What an operator should know:

- *Clients before v0.2.0 (v0.1.0 – v0.1.4): no PSK with a v0.5.5 node, ever.* They speak only
  v1. The four-message exchange first appears in upstream commit `dc6b6d4`, which is not in
  tag `v0.1.4` and is part of the v0.2.0 release (`48b692a`); at tag `v0.1.4` the client
  handles message types 1 and 2 and ignores the rest. A v0.5.5 node drops their Inits and
  sends them Inits they ignore, so the pair never agrees on a PSK and no WireGuard handshake
  between them completes, on any path, in either direction. Nothing reports it: on the
  v0.5.5 node the peer's PQ PSK simply stays `never`. Such clients keep working with nodes up
  to v0.5.4, which still speak v1 with them (06 §10.1), and with each other, so update them
  before the nodes they must reach move to v0.5.5. Upstream
  removed v1 on the statement that no such client remained in its mesh (commit a2e7333).
- *v0.2.0 and v0.2.1 clients: yes*, as with v0.5.4: unauthenticated Init2 both ways, over
  direct UDP paths only (their relay protocol is incompatible, 07 §13), and only while the
  v0.5.5 node's map shows their version; while it shows none (after a coordinator restart,
  until the peer syncs) the v0.5.5 node offers InitAuth, which they cannot read (06 §7.2).
- *v0.3.0 – v0.5.3 clients: yes*, as with v0.5.4, with authenticated Inits. While the older
  node's map does not show the v0.5.5 node's version, the older node offers v1, which now
  goes unanswered (v0.5.4 refused it as well); the exchange then completes at once if the
  v0.5.5 node holds the lower key, otherwise once that map shows the version. The
  crossing-exchange race of nodes before v0.5.4 is unchanged (06 §7.2, §7.3).
- *v0.5.4 and v0.5.5 clients: yes*, in every combination and whatever the maps show.
- *Builds that report a version that is not `vX.Y.Z`:* only if they implement InitAuth (the
  code of v0.3.0 or later), as in v0.5.4. A third-party client MUST NOT send or answer v1
  messages whatever version it reports (06 §3.5, §8).
- *Relays and coordinator.* Their code is unchanged from v0.5.4, and upstream deployed
  neither at this version: its relays stayed on the v0.5.4 build and its coordinator on the
  build of commit `1873261`. A coordinator needs no change for v0.5.5 clients. The
  `client_version` it puts in maps can no longer move a v0.5.5 node to the weaker exchange;
  it still can for nodes up to v0.5.4.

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
   nodes do the opposite with an unknown version and offer v1, which a v0.5.5 node does not
   answer (06 §7.2, §10.1).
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
31. **Clients before v0.2.0 lose every v0.5.5 node** (new in v0.5.5): v1, the only PQ
    exchange they speak, is removed. There is no error on either side, only a peer whose PQ
    PSK stays `never` and that cannot be reached. Update them before the nodes they talk to
    (06 §10.2).
32. **PQ message types 1 and 2 are retired, and silence is the only answer** (v0.5.5): a v1
    Init is dropped before it is read, so its sender cannot tell removal from packet loss
    and keeps retrying. An implementation must neither reuse the numbers nor keep answering
    them: a responder that installs a PSK on an unconfirmed Init is, by upstream's account,
    what "let anyone holding two public keys keep a pair of nodes disconnected". Nodes on
    v0.2.0 – v0.5.4 still accept v1 from a peer their map shows on a release below v0.2.0,
    and v0.2.1 – v0.5.3 also from a peer of unknown version (06 §3.5, §10.1).

## 6. Scope limits

- v0.1.x and v0.2.x client and coordinator internals are not specified; only v0.5.5's behavior
  toward them.
- `zeropoint` itself is described only as far as client and coordinator must serve it, plus the
  behavior changes that affect them.
- The web UI's HTML/CSS is informative; its routes, cookies, and WebAuthn ceremonies are normative
  (02 §8).
