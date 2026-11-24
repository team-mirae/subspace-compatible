<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.6 — interface contract

This directory specifies every externally observable interface of subspace **v0.5.6**: wire
formats, HTTP APIs, cryptographic protocols, certificate profiles, timers, local interfaces and
the behavior each component must exhibit so that an independently built client, coordinator or
relay interoperates with the real v0.5.6 implementations of the other two.

v0.5.6 is a security release on top of [v0.5.5](../v0.5.5/README.md) with eight changes,
spread over all four binaries, none of which alters a message or a file another component
reads. The coordinator answers the ssh-cert endpoint alike for a node that does not exist and
for one the caller has no grant to or from; counts a peer's observation of a node only at an
address that node is already known at; bounds how often one node's reports, or one relay's
usage reports, can make it send every node a new map (a node's change beyond the bound is
held, not refused; relay sync is rate limited and its `day` must be a date); and sends new
maps at the instant a pinhole, a route's review date or a node's keys expire. The relay
closes its oldest unfinished TLS handshake, instead of refusing new connections, when its
pre-handshake budget is full. On Linux the client keeps connections that a policy change cut
from coming back, and answers for its mesh address only on the mesh interface. zeropoint
forwards only WebSocket upgrades as upgrades. Each change is made by one component alone, so
v0.5.6 components work with v0.5.5 ones in every combination, with the differences listed
under §4 (Mixed deployments). §4 lists what changed; for earlier changes see
[v0.5.5](../v0.5.5/README.md#4-changes-since-v054) and the versions before it.

**Release status:** everything was deployed at this version, in this order: the coordinator
(serving v0.5.6 from 2026-11-23 22:00:09Z), both relays (relay `aws`, linux/arm64, from
22:00:50Z; relay `cafe24`, linux/amd64, from about 22:01Z), zeropoint on the gate host (from
22:01:51Z), and the client release (signed manifest, `created` 2026-11-23T22:02:15Z). It is
the first release since v0.5.1 that the coordinator itself runs: from 2026-11-23 17:50:29Z
until then it ran the build of commit `1873261` under the version string
`v0.5.1+syncfix.1873261` (see the [v0.5.2 release status](../v0.5.2/README.md)). The relays
had run the v0.5.4 build since 20:30Z the same day (see the
[v0.5.4 release status](../v0.5.4/README.md)). Of the releases from v0.5.1 on it is the only
one for which coordinator, relays and zeropoint were all replaced.

## 1. Release identity

| Item | Value |
|---|---|
| Version string | `v0.5.6` (linked into `core.Version`); coordinator, relays and zeropoint in service all print it |
| Upstream commit | `8f16cec` ("Merge pull request #29 from team-mirae/security-fixes-2") |
| Released | 2026-11-23: coordinator serving from 22:00:09Z; relays from 22:00:50Z (`aws`) and about 22:01Z (`cafe24`); zeropoint from 22:01:51Z; signed client manifest (Ed25519 + ML-DSA-65, `created` 22:02:15Z), see [10](10-release-and-update.md) |
| Toolchain | Go 1.27.4, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.6"` |
| Git tag | none (the latest upstream tag is `v0.1.4`) |

Reproducibility was verified: building commit `8f16cec` with the flags above gives `subspace`
binaries byte-identical to the signed release, and `hyperspace`, `relay` and `zeropoint`
binaries with the hashes below. By the release facts the binary deployed on the coordinator
(linux/arm64) and those on both relays equal these builds; for zeropoint they record the
deployment, not its platform or a hash comparison.

| Binary | Platform | SHA-256 | Deployed |
|---|---|---|---|
| `subspace` | darwin/arm64 | `4071c466eff9ee68fa1cff3e61e6ba59ea9ee8bb40162dcf888e6da9037ba0f4` | signed release |
| `subspace` | linux/amd64 | `06958514e925ab0bdbe203297d3878bea03ceedf606883f1f9ad6e2277f75b69` | signed release |
| `subspace` | linux/arm64 | `90a8372d17c3a777198391e02095e877b4e6306eb81310fa3405fb85099447c4` | signed release |
| `hyperspace` | linux/amd64 | `6607a966fa3af72ce7a6f8352cf2e0009be0e5d451b73cbc8f0ad12fc22b9247` | no |
| `hyperspace` | linux/arm64 | `f6588f77cc2efce1aed54162ee4a3313de877d8211caa0cd4aad79b398c161b3` | yes: the coordinator, serving from 2026-11-23 22:00:09Z; the deployed binary's hash equals this build's |
| `relay` | linux/amd64 | `ad2bffd6155d4016aafe8ec69ef782dc162199dce5220e3f5e927f8aa6ba4a46` | yes: relay `cafe24`, from about 2026-11-23 22:01Z; the deployed binary's hash equals this build's |
| `relay` | linux/arm64 | `5442135feaf035deb8e3362da4c055f0aa6e15e6c1a6aceeffa6dd5cfc209823` | yes: relay `aws`, from 2026-11-23 22:00:50Z; the deployed binary's hash equals this build's |
| `zeropoint` | linux/amd64 | `9fff89bb3b3a07e640b9538746f2e0aa9e73249f7ccb34a0e96e1d2a423e10ce` | v0.5.6 runs on the gate host from 2026-11-23 22:01:51Z; the release facts name neither the platform nor a hash comparison |
| `zeropoint` | linux/arm64 | `2bc9744a295e9edfd1bcdec2df180986e1b0141b58ebde080caa9ecea005edfb` | see the row above |

Only the `subspace` binaries are in the signed update manifest; `hyperspace`, `relay` and
`zeropoint` are deployed by hand. Their hashes are builds of the release commit with the
flags above. (`zeropoint` is listed here for the first time, because this release changes
and deploys it; the contract still covers it only as far as §6 says.)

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
| — | [vectors/release](vectors/release/) | The real signed v0.5.6 manifest and both signatures |

## 3. What to read to build one component

All three: **00, 01** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps) |
| **Coordinator** (`hyperspace`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (what clients do with `client_version`) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real v0.5.6 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`) differ from what v0.5.6 does; this contract follows
the code. Mixed-version behavior toward v0.2.x components is in each chapter's interop notes and
in the new sections 09 §8, 11 §9 and 12 §12.2.7.

## 4. Changes since v0.5.5

| Component | Change | Where |
|---|---|---|
| Coordinator | **ssh-cert, targets the caller cannot see:** a target the caller has no grant to or from gets exactly the answer of a target that does not exist: 403 `no node "<target>" that this node can reach` (the text is new; it was `no node "<target>" (or you may not see it)`, for unknown targets only). Up to v0.5.5 such a target got the policy refusal, which names its tranche, level or status, so any enrolled node could list nodes in every tranche. A target the caller can see but may not log in to keeps the distinct policy and principal refusals | 09 §4.1, §8; 03 §4 |
| Coordinator | **Observed endpoints:** a peer's observation of a node becomes a candidate only at an IP address that node is already known at: one of its reported `endpoints` or `mapped`, or the address its syncs come from. The observer contributes the port. Up to v0.5.5 any usable address was taken from any node with a grant to or from the observed one | 04 §6.2, §6.3, §9.7, §16 |
| Coordinator | **Sync, a node's state changes:** an active node's changes to its reported state are limited to 20 at once, then one per 30 s. A change beyond that is held: not stored, no new maps, no error and no hint, until a later sync of that node finds a token. The reports of a node that is not active raise no map version at all. Up to v0.5.5 every change raised the version and sent every node a map | 03 §3, §3.1, §5.3, §5.4, §5.7; 04 §6.1; 13 §13.9 |
| Coordinator | **Relay sync:** rate limited per calling node (30 at once, then one per 2 s; 429 with `Retry-After`, before every other check of the endpoint); a non-empty `day` that is not a `YYYY-MM-DD` date is refused with 400 `day must be YYYY-MM-DD`; a changed `day` or `cap_reached_total` is committed at most once a minute per relay (up to v0.5.5: on every sync that carried one, each a commit that sends every node a map) | 08 §4.1, §4.2, §4.5, §4.6, §10, §11; 03 §3.1, §4; 00 §8.4; 13 §13.2.11, §13.9 |
| Coordinator | **Expiries:** the map version is raised at the instant a pinhole expires, an active route reaches its review date or an active node's keys expire, so every node is sent a map built after it. Up to v0.5.5 a destination kept the rule until an unrelated change or the end of its lease (24 h). A new background job and log line. Inbound rules still carry no expiry of their own | 03 §5.4, §5.5; 04 §2.5, §9.2, §16; 13 §13.5, §13.9; 08 §4.4 |
| Relay | **Pre-handshake budget:** when all 256 slots are held, a new connection from a source below its 8 takes the slot of the oldest connection still in its TLS handshake, which is closed. Up to v0.5.5 the new connection was closed, so whoever kept 256 idle connects open locked nodes out of registering | 07 §2, §5.1, §13, §14; 01 §5.3 |
| Client (Linux, kernel datapath) | **Cut connections stay cut:** a connection the inbound rules stop allowing is cut by setting conntrack mark bit 30 on its entry; the nftables table drops marked entries where they arrive and, in a new `output` chain, where the node sends. If marking fails the entry is deleted, as before. Up to v0.5.5 it was always deleted, and the node's own next packet on the connection brought it back as one the node had opened. On close the link is now deleted before the table | 04 §13.1 rule 6, §13.3; 05 §3, §4.1, §9, §11 |
| Client (Linux, both datapaths) | **The mesh address answers only on the mesh interface:** packets addressed to it that arrive on any interface but the mesh one and `lo` are dropped. The kernel datapath's table has the rule in `input`; the userspace datapath, which installed no table up to v0.5.5, installs a `subspace` table with that rule alone (best effort) and deletes it on close | 04 §13.1 rule 9, §13.3, §15, §16; 05 §3, §5.2, §9, §11, §12 |
| zeropoint | **Upgrades:** only a request whose single `Upgrade` header is `websocket` is forwarded as an upgrade; any other upgrade request reaches the route target as a plain request (`Upgrade`, `HTTP2-Settings` and the matching `Connection` tokens removed). Described informatively, in the section of chapter 11 that already describes zeropoint's request handling: neither the client nor the coordinator provides or sees anything different | 11 §7, §9 |

Upstream's `docs/spec.md` and `docs/relay.md` were not changed in this release. Where they
now say less than, or something other than, the code is recorded in 04 §16, 05 §12, 07 §14
and 08 §11. No test vector changed: both generators were run against this release's source
and give the output of v0.5.5 (06 §9, 07 §16).

**Mixed deployments.** No message, file or stored format changed, every change is made by
one component alone, and nothing has to be upgraded in a particular order: v0.5.6
components work with v0.5.5 ones in every combination, and with older ones as v0.5.5 does
([v0.5.5](../v0.5.5/README.md#4-changes-since-v054)). Upstream replaced the coordinator
first, then the relays, then zeropoint, and published the client release last, all within
about two minutes (§1); nothing depended on that order. What each side sees of the other:

- *Older clients, v0.5.6 coordinator.* Requests and maps have the same form. Such a client
  can notice: new maps arriving when a pinhole, a route's review date or a node's keys
  expire; a change of its own endpoints, ports or observations taking effect only at a later
  sync when it has made more than 20 in a row and then more than one per 30 s; candidate
  lists of peers without addresses that only an observer vouched for; and, from
  `subspace ssh`, `coordinator: no node "<t>" that this node can reach (HTTP 403)` for a
  target it has no grant to or from, where a v0.5.5 coordinator gave the policy reason. No
  client parses that text.
- *v0.5.6 clients, older coordinator.* The client's use of the node API did not change. The
  coordinator rows above describe what such a coordinator still does: it keeps an expired
  pinhole or route in the destination's map until the next change, hands out observed
  addresses unchecked, and sends everyone a map for every change any node reports.
- *Older relays, v0.5.6 coordinator.* Their requests are unchanged; they send a date as
  `day` and sync about once a minute, far inside the limit. One that is answered 429 treats
  it as any error: it serves on its cached configuration and retries after 5 s (08 §4.6).
- *v0.5.6 relays, older coordinators and clients.* Unchanged for both. A client whose
  handshake is the one closed to make room sees a failed connection attempt and retries
  with its usual back-off (07 §5.1, §11.2).
- *Linux clients.* Both changes are local to the node that runs v0.5.6. Its peers see only
  that a connection its rules stopped allowing now stays dead whatever the node itself
  sends, and hosts on its other links that its mesh address no longer answers there. A
  kernel-datapath node up to v0.5.5 keeps both weaknesses whatever the rest of the mesh
  runs, and a userspace-datapath node on Linux up to v0.5.5 the second (04 §13.3).
- *zeropoint.* A v0.5.6 zeropoint works with a v0.5.5 daemon and coordinator, and the
  reverse. A route target that relied on a non-WebSocket upgrade through the gate now gets
  a plain request (11 §7).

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
   nodes do the opposite with an unknown version and offer v1, which a node on v0.5.5 or
   later does not answer (06 §7.2, §10.1).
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
31. **Clients before v0.2.0 lose every node on v0.5.5 or later** (new in v0.5.5): v1, the only PQ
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
33. **Cut connections came back on kernel-datapath nodes up to v0.5.5** (fixed in v0.5.6):
    such a node cut a connection by deleting its conntrack entry, and its own next packet on
    the connection (a retransmission, a keepalive, a UDP service's reply) re-created the
    entry as a connection the node had opened, after which the peer's packets passed again.
    A filter must keep a cut connection dead in both directions for as long as either end
    sends (04 §13.1 rule 6, §13.3).
34. **The mesh address answers only on the mesh interface** (Linux, new in v0.5.6). Up to
    v0.5.5 a host on the same link as another interface of a node could reach the node's
    mesh address with no policy applied. Since v0.5.6 such packets are dropped, and so are
    those of containers or VMs on the node that reached the mesh address through a bridge.
    On the userspace datapath the rule needs nf_tables; without it there is only a warning
    (04 §13.1 rule 9, §13.3).
35. **Conntrack mark bit 30 is in use on kernel-datapath nodes** (new in v0.5.6): the
    `subspace` table drops every mesh connection whose mark has it set. Another ruleset on
    the host that sets that bit, or rewrites the whole mark, cuts or revives mesh
    connections (04 §13.3).
36. **Expired pinholes, routes and node keys leave the destinations' rules at once only
    with a v0.5.6 coordinator**, and only on destinations that are in contact with it: rules
    carry no expiry, so a node that cannot sync keeps them until its lease ends, and with a
    coordinator up to v0.5.5 until the next unrelated change (03 §5.5).
37. **A node's own changes can be held back** (v0.5.6 coordinator): after 20 changes of
    its endpoints, ports, version, observations or mapping, each further one waits for a
    sync at which a token is due (one per 30 s). Nothing tells the node; peers, and SSH
    certificates for it, keep its old ports and addresses meanwhile. A client that reports
    something different on every sync keeps itself stale (03 §5.3).
38. **Observations count only at known addresses** (v0.5.6 coordinator): an address a node
    neither reported nor syncs from is never offered to its peers, whoever observed it there
    (04 §6.2).
39. **ssh-cert does not explain refusals for nodes the caller cannot see** (v0.5.6
    coordinator), and the unknown-target text changed: anything that matched
    `(or you may not see it)` needs `that this node can reach` (09 §4.1).
40. **Relay sync is rate limited and checks `day`** (v0.5.6 coordinator): a relay must send
    `day` as `YYYY-MM-DD` or empty and stay within 30 calls at once and one per 2 s; beyond
    that it gets 429, which the v0.5.6 relay treats as any error (08 §4.2, §4.6).
41. **A relay may close an unfinished TLS handshake to admit another connection** (v0.5.6
    relay, when 256 are open); a client must treat it as a failed attempt and retry
    (07 §5.1).
42. **zeropoint forwards only WebSocket upgrades** (v0.5.6): `h2c` and every other protocol
    switch reach the route target as plain requests (11 §7).

## 6. Scope limits

- v0.1.x and v0.2.x client and coordinator internals are not specified; only v0.5.6's behavior
  toward them.
- `zeropoint` itself is described only as far as client and coordinator must serve it, plus the
  behavior changes that affect them. Its own request handling is summarized informatively in
  11 §7, which is where v0.5.6's change to forwarded upgrades is recorded.
- The web UI's HTML/CSS is informative; its routes, cookies, and WebAuthn ceremonies are normative
  (02 §8).
