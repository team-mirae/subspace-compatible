<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.7 — interface contract

This directory specifies every externally observable interface of subspace **v0.5.7**: wire
formats, HTTP APIs, cryptographic protocols, certificate profiles, timers, local interfaces and
the behavior each component must exhibit so that an independently built client, coordinator or
relay interoperates with the real v0.5.7 implementations of the other two.

v0.5.7 is a security release on top of [v0.5.6](../v0.5.6/README.md), and unlike v0.5.6 it
changes things another component sees. The network map has one new field, `mesh_ranges`.
The coordinator rate limits every node call, lets a node have one sync long-poll at a time,
no longer sends a node a map that changes nothing for it, sends a held map again when its
lease is half over, drops reported addresses that have a zone or lie inside the mesh, and
issues SSH user certificates for `login@fqdn` only. The client refuses to enroll with a
coordinator that sends no fingerprint and can be given the fingerprint to insist on; when it
fails closed it keeps the mesh ranges routed to the mesh interface and the mesh domain in
its DNS stub, so mesh traffic and names no longer fall through to the default route and
the system's resolvers; it discards map endpoints it cannot dial, backs off its PQ exchange
retries toward peers that do not answer, bounds what a relay can make it remember, never
blocks its datapath on a relay's TLS stream, and moves a peer to the next relay when one
gives it no handshake. Its built-in sshd never starts without the name its certificates are
bound to. The relay reconnects to the coordinator after renewing its certificate, which ends
the 401s every relay up to v0.5.6 got from its first renewal on. No message layout, key
schedule or stored format changed; the test vectors are those of v0.5.6. §4 lists the
changes and what mixed deployments see; for earlier changes see
[v0.5.6](../v0.5.6/README.md#4-changes-since-v055) and the versions before it.

**Release status:** deployed on 2026-11-25 (UTC) in this order: relay `cafe24` (linux/amd64,
serving v0.5.7 from 22:18:00Z), the client release (signed manifest, `created`
2026-11-25T22:22:14Z, published at once), the coordinator (serving v0.5.7 from 22:23:08Z),
relay `aws` (linux/arm64, from 22:23:32Z), and the node clients that upstream operates, by
`subspace update` (22:23:50Z, 22:24:12Z, 22:24:22Z). zeropoint was not rebuilt or replaced:
the gate host runs the v0.5.6 zeropoint binary next to a v0.5.7 node client, and no
zeropoint code changed. The signed manifest has no `windows/amd64` and no `android` file;
those clients are built from this contract in other repositories.

## 1. Release identity

| Item | Value |
|---|---|
| Version string | `v0.5.7` (linked into `core.Version`); coordinator, relays and updated node clients print it; zeropoint in service prints `v0.5.6` |
| Upstream commit | `a622154` ("Merge pull request #30 from team-mirae/security-fixes-3") |
| Released | 2026-11-25: relay `cafe24` from 22:18:00Z; signed client manifest (Ed25519 + ML-DSA-65, `created` 22:22:14Z), see [10](10-release-and-update.md); coordinator serving from 22:23:08Z; relay `aws` from 22:23:32Z |
| Toolchain | Go 1.27.4, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.7"` |
| Git tag | none (the latest upstream tag is `v0.1.4`) |

Reproducibility was verified: commit `a622154` was built twice with the flags above (once
for the binaries deployed by hand, once by the publishing script), and both builds gave
`subspace` binaries byte-identical to the signed release and the `hyperspace` and `relay`
hashes below. The binaries copied to the coordinator and to both relays were checked against
these hashes on the hosts before they were installed.

| Binary | Platform | SHA-256 | Deployed |
|---|---|---|---|
| `subspace` | darwin/arm64 | `0573ec9712c11655cdd91e9e02f3e3c84b28efa661c253e00a3678e4205716e1` | signed release |
| `subspace` | linux/amd64 | `c90a221b91943090c1349ffc1fac7e9c2bf114bd067142dea24dd4d5cfb3ccf8` | signed release |
| `subspace` | linux/arm64 | `4551366a50fdca878e08ca09b2801e59e76185b25795655df82f815330ff7280` | signed release |
| `hyperspace` | linux/amd64 | `5d2c99ace478cadc01b200136bb141ffc77a8fb7495b308d15ab6af1386399d4` | no |
| `hyperspace` | linux/arm64 | `949d2d88098c0bf186c4086108f5de1bc841b7ef45ca3728e3b8f4007e5af20a` | yes: the coordinator, serving from 2026-11-25 22:23:08Z; hash checked on the host |
| `relay` | linux/amd64 | `8ba9617a36d1212f1d76f9c6ade9063025ab4d0938e117c0985f0e65c2567625` | yes: relay `cafe24`, from 2026-11-25 22:18:00Z; hash checked on the host |
| `relay` | linux/arm64 | `0d3e20ecf21493a04d8bfd3e034eaa66aedfc09f3d71062281c37b344edea46b` | yes: relay `aws`, from 2026-11-25 22:23:32Z; hash checked on the host |
| `zeropoint` | linux/amd64 | `39f5ab2d95951868c11b769a69c89f65da62970f3b44a9c93d11821f83d1f975` | no: the gate host keeps the v0.5.6 binary |
| `zeropoint` | linux/arm64 | `65bdbca672cb2ac43d2a8abb9f64eba27934f04537b03cd7c7c97213bb8603f7` | no: see the row above |

Only the `subspace` binaries are in the signed update manifest; `hyperspace` and `relay` are
deployed by hand. The `zeropoint` hashes are builds of the release commit with the flags
above, listed for completeness: its code is that of v0.5.6 and only the version string and
the shared packages it links differ.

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
| — | [vectors/release](vectors/release/) | The real signed v0.5.7 manifest and both signatures |

## 3. What to read to build one component

All three: **00, 01** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps) |
| **Coordinator** (`hyperspace`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (what clients do with `client_version`) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real v0.5.7 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`) differ from what v0.5.7 does; this contract follows
the code. Mixed-version behavior toward v0.2.x components is in each chapter's interop notes and
in the new sections 09 §8, 11 §9 and 12 §12.2.7.

## 4. Changes since v0.5.6

| Component | Change | Where |
|---|---|---|
| Coordinator | **Every node call is rate limited per node.** New classes, refused with 429 and `Retry-After`: sync requests (100 at once, then one per 2 s), gate configuration (20, then one per 5 s), the release manifest (10, then one per minute) and release files (6, then one per 30 minutes; every request counts, range requests too). Up to v0.5.6 only the calls that sign or commit were limited, and any enrolled node, a quarantined one included, could repeat the others as fast as the coordinator answered | 03 §3, §3.1, §4; 10 §4.3; 11 §2, §3; 13 §13.9; 00 §8.4 |
| Coordinator | **One sync long-poll per node.** A node's new sync ends its previous one, which is answered 429 with `Retry-After: 1` and `replaced by a newer sync from this node`, and gets no map | 03 §5.4, §5.8 |
| Coordinator | **A version that changes nothing in a node's map is not sent to it.** The coordinator remembers, per node and in memory, the version, a digest and the lease of the map it last sent; a new version whose map differs from that one only in `version`, `issued`, `lease_expires` and `tickets` is not sent while the node says it holds that map, and the long-poll goes on. Versions a node sees can therefore skip. Up to v0.5.6 every change of any node's live state went to every node as a full signed map | 03 §5.4, §5.5, §5.9; 04 §10.1; 08 §4.5 |
| Coordinator | **Leases are refreshed.** A node that holds the map last sent to it is sent that map again, newly issued, once half of the 24 h lease or less is left, whether or not anything changed, and so can receive a map with the version it already holds. After a coordinator restart every node is sent one map. Up to v0.5.6 nothing renewed a lease in a mesh where nothing changed, and nodes failed closed after 24 h | 03 §5.5, §5.9; 04 §10.1; 01 §9 |
| Coordinator | **Reported addresses:** an address with an IPv6 zone, or inside the deployment's `mesh_cidr`, is dropped from a node's `endpoints`, `observed` and `mapped`, like the unspecified, multicast, loopback and link-local ones before it. Up to v0.5.6 a zoned address reached peers' maps, where it made a kernel-datapath node refuse its whole peer update | 03 §5.3; 04 §6.1, §6.3 |
| Coordinator, client | **New map field `mesh_ranges`:** the deployment's `mesh_cidr`, in every map. The client routes these ranges to the mesh interface for as long as the tunnel is up | 04 §3.1, §8, §11.1; 05 §5.4, §5.8 |
| Coordinator | **SSH user certificates carry `<login>@<target fqdn>` and nothing else.** The plain login, added up to v0.5.6 for a target on a client before v0.3.0, a target not heard from since a coordinator restart, or one reporting `ssh_host_legacy`, is gone, and with it the version gate. `ssh_host_legacy` is still accepted and stored; nothing reads it | 09 §3.1.1, §8; 00 §9; 13 §13.2.14 |
| Client | **Enrollment needs the coordinator fingerprint.** An `enroll/start` response without `fingerprint` is refused (up to v0.5.6: nothing was printed and the final comparison was skipped). `subspace up --fingerprint F` and `relay enroll --fingerprint F` enroll only with the coordinator whose fingerprint is F. the plain form of `subspace status` prints the pinned coordinator's fingerprint (the styled terminal form does not), and the status JSON has `coordinator_fingerprint` | 02 §3.7, §9; 01 §8.6; 08 §2.1; 12 §12.1.1–§12.1.3, §12.2.3–§12.2.5 |
| Client | **Failing closed keeps mesh traffic and names inside.** When the lease runs out, a sync is answered 401, or the daemon starts with a cached map whose lease is over, the node applies a map with no peers, rules, names, relays or tickets but with its address, the mesh ranges and the mesh domain. Routes to peers are no longer removed before the tunnel goes down, the mesh ranges stay routed to the mesh interface, and the DNS stub answers NXDOMAIN for mesh names. Up to v0.5.6 the routes went with the peers and the stub kept the old names, so mesh addresses were reached by the default route, in clear | 04 §10.2, §11.1, §14.4; 05 §5.4; 03 §6.3; 12 §12.2.8 |
| Client | **Map endpoints it cannot dial are discarded** before path selection and the PQ exchange see them: a zone, port 0, unspecified, multicast, loopback, link-local, or inside `mesh_ranges`. On the Linux kernel datapath a peer the kernel refuses no longer stops the others from being configured or removed | 04 §12.5; 05 §5.5, §5.7 |
| Client | **PQ exchange retries back off.** Three retries 5 s apart, then the wait doubles up to 5 minutes, until the peer shows itself or the map brings new addresses for it; a rotation goes first only to the address the peer last answered from. Up to v0.5.6 an Init went to up to four addresses of every peer without a PSK every 5 s, forever. No message changed | 06 §7.8 |
| Client | **Observed addresses** of a peer are reported for 15 minutes after its last handshake (was 150 s) | 04 §6.2; 03 §5.2; 05 §4.1 |
| Client | **A relay can no longer exhaust or stall a node.** A Status `NotRegistered` or `Denied` is applied only for a current peer the node sent to through that relay in the last 10 s, and the tables are pruned and capped. Frames for a relay's TLS stream wait in a queue of 256 for a writer and are dropped when it is full; a failed write drops the registration at once, and after a write timeout the relay is tried after the others for a while. A relay that gives a peer no handshake although packets went to it is passed over for that peer, and the next relay gets its turn. No frame changed | 07 §7.1, §11.3, §11.7, §11.8 |
| Client | **SSH on the node:** the built-in sshd does not start without the FQDN its principals are bound to; `ssh setup-host` requires it, writes `AuthorizedPrincipalsFile none`, checks the effective configuration with `sshd -T` and puts the previous drop-in back when that fails | 09 §5.5, §5.6; 12 §12.1.9 |
| Relay | **Reconnects to the coordinator after renewing its certificate,** and once more on a new connection after a 401. Up to v0.5.6 a relay kept the connection it had opened with the old certificate, and was refused from its first renewal (about four days after it enrolled) until its process restarted | 08 §4.6; 01 §5.1; 03 §7.1; 12 §12.4.4 |

Upstream's `docs/spec.md` describes these changes; where the documents and the code still
differ is recorded in the chapters' "Docs vs code" sections. No test vector changed: both
generators were run against this release's source and give the output of v0.5.6 (06 §9, 07 §16).

**Mixed deployments.** No message layout or stored format changed, but this release is not
neutral: the coordinator sends less, refuses more and issues different SSH certificates,
and the client refuses a coordinator that shows no fingerprint. Upstream replaced one relay,
published the client release, replaced the coordinator and the other relay, then updated
clients, within about six minutes (§1); nothing depended on that order. What each side sees
of the other:

- *Older clients, v0.5.7 coordinator.* They ignore `mesh_ranges`. They are sent far fewer
  maps: a sync that would have brought an unchanged map now ends 204 at the long-poll
  deadline, and they ask again with the same `known_version`. They can be sent a map with
  the version they hold and take it: clients since v0.3.0 order maps by `issued`, not by
  version, and v0.2.x clients apply any verified map. A client that opens a second sync before the first has ended (none upstream
  does) gets 429 on the first. `subspace ssh` into a target whose sshd matches the plain
  login no longer works: see the SSH item below.
- *v0.5.7 clients, older coordinator.* Without `mesh_ranges` only the routes to peers the
  node has had stay in place when it fails closed; a mesh address it never had a peer for
  still leaves by the default route. The coordinator still sends a map for every change and
  renews no lease on an idle mesh. A v0.2.x coordinator sends no fingerprint and cannot be
  enrolled with.
- *SSH, v0.5.7 coordinator, older targets.* A certificate for login L on node N has the one
  principal `L@<fqdn of N>`. A target whose sshd accepts only the plain login refuses it:
  the built-in sshd of a client before v0.3.0, and a system sshd whose drop-in was written by
  a `setup-host` before v0.3.0. Update the client, or run `subspace ssh setup-host` again.
  Targets on v0.3.0 or later with a current drop-in are unaffected.
- *Older relays, v0.5.7 coordinator.* Unchanged requests and answers. They still lose the
  coordinator at their first renewal (a restart of the coordinator, which closes the
  connection, gives them one more week).
- *v0.5.7 relays, older coordinators and clients.* Nothing on the wire differs.
- *v0.5.7 clients and older relays or peers.* Nothing on the wire differs. A peer that is
  switched off is tried less often; one that comes back starts its own exchange at once.
- *zeropoint.* The v0.5.6 zeropoint works unchanged with a v0.5.7 daemon and coordinator.
  Its gate-configuration fetch every 30 s is far inside the new limit.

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
6. **Leases are not refreshed on an idle mesh by coordinators up to v0.5.6** (fixed in
   v0.5.7): after 24 h with no change, their clients fail closed until the next map arrives.
   A v0.5.7 coordinator sends a held map again when its lease is half over (03 §5.9).
7. **Mesh IPv6 is not in use, now strictly**: no IPv6 mesh address is allocated, and the v0.3.x and later
   filter drops anything new not addressed to `mesh_ip4` (04 §13, 05 §5.2).
8. **Expired node certificates fail the TLS handshake** (unchanged), so a node offline for more
   than 7 days can't renew and must re-enroll (01 §5, 03 §7).
9. **Relays up to v0.5.6 lose the coordinator after their first certificate renewal** (fixed in
   v0.5.7): the pooled TLS connection keeps presenting the retired certificate until the relay
   restarts or the connection ends; meanwhile the denylist, revoked serials and the enabled
   flag do not reach the relay, and its usage is not reported. A v0.5.7 relay opens new
   connections after renewing (08 §4.6).
10. **Deleted nodes' certificates** (fixed in v0.4.0): they stay in `revoked_serials` until they
    expire. A v0.3.x coordinator left them out (01 §7).
11. **A plain renewal doesn't revoke the superseded certificate** for relays and zeropoint, by
    design: it has the same key, identity and name (03 §7). A renewal after a rename does
    (v0.4.1).
12. **Plain-login SSH certificates** (issued by coordinators up to v0.5.6, gone in v0.5.7)
    opened every legacy host in the tranche while any pre-v0.3.0 node or old `setup-host`
    drop-in remained, and right after a coordinator restart; what a target looked like was
    its own report. A v0.5.7 coordinator never issues one, so such hosts refuse logins until
    they are updated (09 §3.1.1, §8).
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
    with a coordinator on v0.5.6 or later**, and only on destinations that are in contact with it: rules
    carry no expiry, so a node that cannot sync keeps them until its lease ends, and with a
    coordinator up to v0.5.5 until the next unrelated change (03 §5.5).
37. **A node's own changes can be held back** (coordinator on v0.5.6 or later): after 20 changes of
    its endpoints, ports, version, observations or mapping, each further one waits for a
    sync at which a token is due (one per 30 s). Nothing tells the node; peers, and SSH
    certificates for it, keep its old ports and addresses meanwhile. A client that reports
    something different on every sync keeps itself stale (03 §5.3).
38. **Observations count only at known addresses** (coordinator on v0.5.6 or later): an address a node
    neither reported nor syncs from is never offered to its peers, whoever observed it there
    (04 §6.2).
39. **ssh-cert does not explain refusals for nodes the caller cannot see** (coordinator on
    v0.5.6 or later), and the unknown-target text changed: anything that matched
    `(or you may not see it)` needs `that this node can reach` (09 §4.1).
40. **Relay sync is rate limited and checks `day`** (coordinator on v0.5.6 or later): a relay must send
    `day` as `YYYY-MM-DD` or empty and stay within 30 calls at once and one per 2 s; beyond
    that it gets 429, which a relay on v0.5.6 or later treats as any error (08 §4.2, §4.6).
41. **A relay may close an unfinished TLS handshake to admit another connection** (relay on
    v0.5.6 or later, when 256 are open); a client must treat it as a failed attempt and retry
    (07 §5.1).
42. **zeropoint forwards only WebSocket upgrades** (since v0.5.6): `h2c` and every other protocol
    switch reach the route target as plain requests (11 §7).

43. **Every node call can be answered 429** (v0.5.7 coordinator): sync, gate configuration,
    the release manifest and release files are limited per node like the signing calls
    before them. A client must treat 429 on any of them as a reason to wait, not as a
    rejection of the node (03 §3.1).
44. **A second sync from the same node ends the first** (v0.5.7 coordinator) with 429. An
    implementation that keeps two long-polls open, or starts a new one before cancelling
    the old, makes its own syncs fail in turn (03 §5.8).
45. **No map does not mean no change of version** (v0.5.7 coordinator): a client is not
    sent versions that leave its map as it is, so the version it holds can lag behind the
    coordinator's for hours, and the next map it gets may carry the same version or skip
    many. Order maps by `issued`, never by version, and do not treat an equal version as a
    replay (03 §5.9, 04 §10.1).
46. **SSH certificates name one host** (v0.5.7 coordinator): an sshd that matches the plain
    login refuses every certificate. Each target's sshd must accept `<login>@<its fqdn>`
    (09 §3.1.1, §8).
47. **Enrollment without a fingerprint is refused** by clients and relays on v0.5.7: a
    coordinator must send `fingerprint` in the `enroll/start` response, as every upstream
    coordinator after v0.2.x does (02 §3.7, 01 §8.6).
48. **Failing closed must not open the default route** (new in v0.5.7 clients): a client
    that removes its peers' routes when the lease runs out, or keeps answering old mesh names,
    sends mesh traffic in clear to whoever answers for those addresses on the local network.
    Keep the mesh ranges and every route once added pointed at the tunnel until the tunnel
    itself goes down, and answer NXDOMAIN for mesh names meanwhile (04 §10.2, 05 §5.4).
49. **Offline peers are retried slowly** (v0.5.7 clients): after three quick retries the PQ
    exchange backs off to one attempt per 5 minutes. Recovery when such a peer returns
    relies on that peer starting its own exchange, or on the map bringing new addresses for
    it; an implementation that waits to be contacted and also backs off without those
    resets can stay disconnected for minutes (06 §7.8).
50. **A relay's Status frames are not trusted blindly** (v0.5.7 clients): one for a
    destination the node did not just send to through that relay is ignored. A relay
    implementation must answer the frame that failed, promptly, or the sender keeps trying
    it (07 §7.1).

## 6. Scope limits

- v0.1.x and v0.2.x client and coordinator internals are not specified; only v0.5.7's behavior
  toward them.
- `zeropoint` itself is described only as far as client and coordinator must serve it, plus the
  behavior changes that affect them. Its own request handling is summarized informatively in
  11 §7, which is where v0.5.6's change to forwarded upgrades is recorded; v0.5.7 changes
  nothing in zeropoint.
- The web UI's HTML/CSS is informative; its routes, cookies, and WebAuthn ceremonies are normative
  (02 §8).
