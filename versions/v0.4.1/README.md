<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.4.1 — interface contract

This directory specifies every externally observable interface of subspace **v0.4.1**: wire
formats, HTTP APIs, cryptographic protocols, certificate profiles, timers, local interfaces and
the behavior each component must exhibit so that an independently built client, coordinator or
relay interoperates with the real v0.4.1 implementations of the other two.

v0.4.1 is a bug-fix release on top of [v0.4.0](../v0.4.0/README.md): every wire format, endpoint,
certificate profile and message is unchanged, except one new 503 answer of `enroll/start`. §4
lists what changed; for earlier changes see [v0.4.0](../v0.4.0/README.md#4-changes-since-v033) and
[v0.3.3](../v0.3.3/README.md#4-changes-since-v021).

**Release status:** the coordinator (`hyperspace`) runs v0.4.1 (deployed 2026-11-21 06:31Z,
replacing v0.3.0). The v0.4.1 **client** has not been signed or published yet; nodes are offered
v0.4.0. This directory describes the v0.4.1 code; §1 gives the reproducible build hashes.

## 1. Release identity

| Item | Value |
|---|---|
| Version string | `v0.4.1` (linked into `core.Version`) |
| Upstream commit | `4d703c0` ("store: leave empty tables out of snapshots so a new table doesn't block rollback") |
| Released | coordinator deployed 2026-11-21; client manifest **not yet signed or published** (see [10](10-release-and-update.md) §7.2) |
| Toolchain | Go 1.27.1, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.4.1"` |
| Git tag | none (the latest upstream tag is `v0.1.4`) |

Builds of commit `4d703c0` with the flags above. The deployed coordinator binary (linux/arm64)
is byte-identical to the `hyperspace` linux/arm64 build below.

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `c6393c2e7ceed7c2cac7288af643c99be0699e432eaa67455f6f70de90075e6a` |
| `subspace` | linux/amd64 | `0dd2327f1bdd30b5900fba56320860d5216c8911c3d5d342e1aa066f681865f7` |
| `subspace` | linux/arm64 | `c3483c84d9aea27f0d81a70aa2c06fe9827bdf3023da63a9bfd41d856a16339b` |
| `hyperspace` | linux/amd64 | `444c6de382b1f73a31fc6d657be91c5cf56dbb530750a1235eb72c874e3391ed` |
| `hyperspace` | linux/arm64 | `4b6a5fd32ab48991dccbcdd371a308f755afe08c04c331ef1d2714acd68f7060` (deployed) |
| `relay` | linux/amd64 | `5c55e4cc8d84f80f7e2d1e293a37c36c47fd153e7ac6577f1216710d7802cdf6` |
| `relay` | linux/arm64 | `05f3a9387354d97f9496bc3704cfa03c9c194db2d792a45d307eaaabb1258ab5` |

## 2. Documents

| # | Document | Contents |
|---|---|---|
| 00 | [Overview](00-overview.md) | Architecture, trust model, key inventory, naming, identifiers, wire encoding conventions, HTTP conventions, version gates |
| 01 | [PKI](01-pki.md) | CA hierarchy, every certificate profile (incl. the coordinator mesh TLS certificate), every TLS connection, coordinator fingerprint, revocation, non-X.509 signing keys, key sealing |
| 02 | [Enrollment and web](02-enrollment-and-web.md) | Device-code enrollment (typed code, fingerprint), WebAuthn relying party, sessions, registration links, rate limits, full web HTTP surface |
| 03 | [Node API](03-node-api.md) | Every node-facing `/api/v1` endpoint, SNI and mesh-only mode, per-node rate limits, sync long-poll, renewal, service certificates, client sync loop |
| 04 | [Network map and policy](04-netmap-and-policy.md) | How the coordinator builds each node's map; how the client applies it: map ordering, peers, packet filter, mesh DNS |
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
| — | [../v0.4.0/vectors/release](../v0.4.0/vectors/release/) | The latest signed manifest (v0.4.0) and both signatures; v0.4.1 is not yet signed |

## 3. What to read to build one component

All three: **00, 01** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps) |
| **Coordinator** (`hyperspace`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (version selection) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real v0.4.1 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`) differ from what v0.4.1 does; this contract follows
the code. Mixed-version behavior toward v0.2.x components is in each chapter's interop notes and
in the new sections 09 §8, 11 §9 and 12 §12.2.7.

## 4. Changes since v0.4.0

| Component | v0.4.0 | v0.4.1 | Where |
|---|---|---|---|
| Client | After a 409, a failing renewal (403, or 429 from the renewal rate limit) is followed by an immediate re-poll: a tight 409/renew loop | The error backoff (1 s doubling to 60 s) | 03 §6.1 |
| Coordinator | A rename retires nothing; certificates naming the old FQDN stay valid until they expire | A renewal whose SAN is not the current FQDN retires the node's current and service certificates, as a non-strict renewal does | 03 §7; 01 §7; 08 §4.3 |
| Client | A renamed node keeps its old-name certificate until its scheduled renewal | Renews within 30 s when `self.fqdn` is not among its SANs; after every renewal it re-registers with every relay (new connection first) so a retired certificate's registration is replaced before relays drop it | 03 §7.1; 07 §11.2 |
| Coordinator | A full pending-enrollment table drops its oldest entry, even one already approved but not yet collected (orphaning the node) | Only entries without a result are dropped; if all are approved, `enroll/start` answers **503** with `Retry-After: 30` | 02 §3.5, §3.8; 00 §8 |
| Coordinator | Snapshots name every table, so a v0.3.x coordinator can't open a v0.4.0 store | Empty tables are left out; v0.3.x opens a v0.4.1 store while `retiredcerts` is empty | 13 §13.3.3 |

**Mixed deployments.** All combinations of v0.3.3, v0.4.0 and v0.4.1 clients and coordinators
interoperate. Against a v0.4.1 coordinator, v0.4.0 and earlier clients renew a rename only at
their scheduled renewal (that renewal then retires the old-name certificates), and don't
re-register with relays after renewing, so a relay may drop their registration briefly when it
learns of the retirement; they reconnect with the new certificate.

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

## 6. Scope limits

- v0.1.x and v0.2.x client and coordinator internals are not specified; only v0.4.1's behavior
  toward them.
- `zeropoint` itself is described only as far as client and coordinator must serve it, plus the
  behavior changes that affect them.
- The web UI's HTML/CSS is informative; its routes, cookies, and WebAuthn ceremonies are normative
  (02 §8).
