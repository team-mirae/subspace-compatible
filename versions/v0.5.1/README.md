<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.1 — interface contract

This directory specifies every externally observable interface of subspace **v0.5.1**: wire
formats, HTTP APIs, cryptographic protocols, certificate profiles, timers, local interfaces and
the behavior each component must exhibit so that an independently built client, coordinator or
relay interoperates with the real v0.5.1 implementations of the other two.

v0.5.1 lets an operator-defined DNS record name anything outside the mesh domain (an
*override*: each node's stub answers the name and every name under it before any resolver is
asked) and accepts `0.0.0.0` and `::` as record targets, which blocks a name, on top of
[v0.5.0](../v0.5.0/README.md). No wire format changes: overrides arrive as ordinary `dns` map
records, which v0.5.0 and older clients load and never consult. §4 lists what changed; for
earlier changes see [v0.5.0](../v0.5.0/README.md#4-changes-since-v042) and the versions
before it.

**Release status:** coordinator serving v0.5.1 from 2026-11-21 08:37:56Z; client published
(signed manifest, `created` 2026-11-21T08:43:36Z). The relays were not redeployed (they
stayed on v0.3.0).

## 1. Release identity

| Item | Value |
|---|---|
| Version string | `v0.5.1` (linked into `core.Version`) |
| Upstream commit | `1247cf2` ("Merge pull request #20 from team-mirae/dns-any-name") |
| Released | 2026-11-21: coordinator serving from 08:37:56Z; signed client manifest (Ed25519 + ML-DSA-65, `created` 08:43:36Z), see [10](10-release-and-update.md) |
| Toolchain | Go 1.27.4, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.1"` |
| Git tag | none (the latest upstream tag is `v0.1.4`) |

Reproducibility was verified: building commit `1247cf2` with the flags above gives `subspace`
binaries byte-identical to the signed release. The coordinator ran a v0.5.1 build (its journal
shows the version), but the deployed file was not kept, so it could not be compared with the
`hyperspace` build below.

| Binary | Platform | SHA-256 | Deployed |
|---|---|---|---|
| `subspace` | darwin/arm64 | `bbfeb43a089181a2b44a7cfbb50fda5da1e923bf5e1cd15013ed770908abbd6f` | signed release |
| `subspace` | linux/amd64 | `f0766d96558ff0951bb6c31ad40b8dbc2d2f5c740718693d05f2b18a83f84ad2` | signed release |
| `subspace` | linux/arm64 | `0fa5d1c6c6df6fd56e6f2a1dce17eda35a0ea04467e4c994882368f1bab3f58e` | signed release |
| `hyperspace` | linux/amd64 | `5bd02141c2e3aad1bb83338554a969d6c3f23d6d07f33e860ca0ce6949021274` | no |
| `hyperspace` | linux/arm64 | `ab3912608195050d766d99aa8ef449b80fdac2088e9fb19cd945a715bbe77419` | a v0.5.1 build was deployed; the deployed file was not kept, so its hash was not compared |
| `relay` | linux/amd64 | `5e057b07a417a3c6ebcd6aab631409fb36694694d5eb21d34af458d2a2cee88c` | no (relays stayed on v0.3.0) |
| `relay` | linux/arm64 | `6f1102713360f17acecff365c4d8d5bcce0939cc7a5a52358651ef6eb78eb998` | no (relays stayed on v0.3.0) |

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
| — | [vectors/release](vectors/release/) | The real signed v0.5.1 manifest and both signatures |

## 3. What to read to build one component

All three: **00, 01** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps) |
| **Coordinator** (`hyperspace`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (version selection) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real v0.5.1 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`) differ from what v0.5.1 does; this contract follows
the code. Mixed-version behavior toward v0.2.x components is in each chapter's interop notes and
in the new sections 09 §8, 11 §9 and 12 §12.2.7.

## 4. Changes since v0.5.0

| Component | Change | Where |
|---|---|---|
| Coordinator | A `dnsrecord` name may lie outside the mesh domain (an override). Refused: the mesh domain itself, a name above it, and a name that is or lies above `control_host`, `webauthn_rp_id`, `gate_domain` or `relay_domain`; new error texts. No new table or field | 13 §13.2.16 |
| Coordinator | `0.0.0.0` and `::` are accepted as literal targets of any record (v0.5.0 refused unspecified addresses) | 13 §13.2.16; 04 §5.1, §8.4 |
| Coordinator | Overrides are sent to every non-quarantined node, limited only by the record's tranche list, as ordinary `dns` map records; they never add the mesh domain as a search domain | 04 §5.1, §8.1 |
| Coordinator | `hyperspace dns` name arguments: a single label, or a name ending in a tranche name, is relative to the mesh domain; anything else, and any name with a trailing dot, is taken as given (v0.5.0 appended the mesh domain to every name not under it) | 13 §13.6.11; 12 §12.3.6 |
| Client | The stub answers an override for its name and every name under it (nearest record wins) before anything is forwarded; qtypes and address families the record has no address for get an empty NOERROR answer | 04 §14.1, §14.3 |

**Mixed deployments.** Between v0.5.0 and v0.5.1 neither side has to be upgraded first. A
v0.5.1 coordinator works with every client a v0.5.0 coordinator works with: clients before
v0.5.1 receive overrides as ordinary map records,
never consult them and forward those names as before, so an override has no effect on them;
a `0.0.0.0` or `::` answer on a mesh name is served by them like any address. A v0.5.1
client against a v0.5.0 coordinator never receives an override (v0.5.0 cannot store one) and
behaves like v0.5.0. An override takes effect on a node once coordinator and node both run
v0.5.1 and the node's queries reach its stub (04 §14.1). Store rollback: a v0.5.0
coordinator opens a v0.5.1 store, but keeps sending the overrides in it and cannot change
or delete them; a v0.4.x coordinator opens it while `dnsrecord` is empty and no `dnssettings`
row exists (13 §13.5, §13.3.3).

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
    everything under it) in v0.5.1; an outside name whose last label is a tranche name is
    still taken as relative unless written with a trailing dot (13 §13.6.11).
20. **Overrides are not uniform across a mesh**: clients before v0.5.1 ignore them, and a
    v0.5.1 client applies them only to queries that reach its stub (all queries with
    `dns_upstreams` or the resolv.conf method; otherwise mesh names only, so none)
    (04 §14.1).
21. **Rolling the coordinator back to v0.5.0 with overrides stored** leaves them live and
    out of reach of v0.5.0's `hyperspace dns` commands; delete them first (13 §13.5).

## 6. Scope limits

- v0.1.x and v0.2.x client and coordinator internals are not specified; only v0.5.1's behavior
  toward them.
- `zeropoint` itself is described only as far as client and coordinator must serve it, plus the
  behavior changes that affect them.
- The web UI's HTML/CSS is informative; its routes, cookies, and WebAuthn ceremonies are normative
  (02 §8).
