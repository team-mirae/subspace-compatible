<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.4.0 — interface contract

This directory specifies every externally observable interface of subspace **v0.4.0**: wire
formats, HTTP APIs, cryptographic protocols, certificate profiles, timers, local interfaces and
the behavior each component must exhibit so that an independently built client, coordinator or
relay interoperates with the real v0.4.0 implementations of the other two.

v0.4.0 is a bug-fix release on top of [v0.3.3](../v0.3.3/README.md): every wire format, endpoint,
certificate profile and message is unchanged. §4 lists what changed; for the changes from v0.2.1
to v0.3.3 see the [v0.3.3 contract](../v0.3.3/README.md#4-changes-since-v021).

## 1. Release identity

| Item | Value |
|---|---|
| Version string | `v0.4.0` (linked into `core.Version`) |
| Upstream commit | `d34ab5b` ("Fix sync spin on rejected maps, DNS domain handling, deleted-node revocation") |
| Released | 2026-11-21 (manifest `created` 06:16:12Z), signed client manifest (Ed25519 + ML-DSA-65), see [10](10-release-and-update.md) |
| Toolchain | Go 1.27.1, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.4.0"` |
| Git tag | none (the latest upstream tag is `v0.1.4`) |

Reproducibility was verified: building commit `d34ab5b` with the flags above gives `subspace`
binaries byte-identical to the signed release.

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `ff53b30b675246b4db6fe39eeb508490980ce5de39e2e5361d96c3bf0323f0bc` |
| `subspace` | linux/amd64 | `1645f783123b9a2a459b09b49e477bc0faedf124a71bd313fa8be37750fc068c` |
| `subspace` | linux/arm64 | `ccc5bbf78b0e0ad62f5668f3d5af1ed875d1205bda678e3826ea3543c51879e9` |
| `hyperspace` | linux/amd64 | `b217bff4231b15a2eab9d811f4a6504df6759b54620e9604f4a14a09eba140d5` |
| `hyperspace` | linux/arm64 | `39d96130f1db0856360e935e037af37377709c500368cedf74408e36835f61b1` |
| `relay` | linux/amd64 | `654f0727eaf8d7a9918b7dfa126570e35c3339880b10724fa34c4c0771e70646` |
| `relay` | linux/arm64 | `1b3e7f2d56323da51f3764d5d78b5f26dc6ee837c158c96ecb04ceda797aae78` |

Only the `subspace` binaries are in the signed update manifest; `hyperspace` and `relay` are
deployed by hand, and the hashes above are of builds of `d34ab5b`, not of whatever a given
deployment runs. (The live coordinator was never deployed at v0.4.0; it went from v0.3.0 to
[v0.4.1](../v0.4.1/README.md).)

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
| — | [vectors/release](vectors/release/) | The real signed v0.4.0 manifest and both signatures |

## 3. What to read to build one component

All three: **00, 01** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps) |
| **Coordinator** (`hyperspace`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (version selection) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real v0.4.0 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`) differ from what v0.4.0 does; this contract follows
the code. Mixed-version behavior toward v0.2.x components is in each chapter's interop notes and
in the new sections 09 §8, 11 §9 and 12 §12.2.7.

## 4. Changes since v0.3.3

| Component | v0.3.3 | v0.4.0 | Where |
|---|---|---|---|
| Client | A rejected map (bad signature, or older than the held one) is re-polled at once; the coordinator answers at once while versions differ, so the two spin | Both rejections use the error backoff (1 s doubling to 60 s) | 03 §5.6, §6.1; 04 §10 |
| Client | A held map issued in the future (coordinator clock ran ahead) blocks every map until that time | A map whose `issued` is within 5 min of the client's clock replaces a held map issued more than 5 min in the future | 01 §8.1; 03 §5.6; 04 §10 |
| Client | One invalid search domain refuses the whole DNS installation; an upper-case `mesh_domain` is refused | Domains are lowercased and a trailing dot removed; invalid search domains are dropped (logged) and the rest installed; only an invalid `mesh_domain` refuses | 04 §14.2; 05 §10 |
| Coordinator | `node delete` drops the node's serials from `revoked_serials` | Its unexpired node and service certificates (and `revoked_certs`) go to the new `retiredcerts` table and stay listed until they expire | 01 §7; 08 §4.3; 13 §13.2.15 |
| Coordinator | — | New store table `retiredcerts`; a v0.3.x coordinator can't open a store written by v0.4.0 (downgrade needs a pre-upgrade backup) | 13 §13.2, §13.3.3 |
| Docs | docs/relay.md said kernel-datapath nodes report relay-observed mappings | Corrected: only the userspace datapath reports them (unchanged behavior) | 04 §16 |

**Mixed deployments.** All combinations of v0.3.3 and v0.4.0 clients and coordinators
interoperate. A v0.3.3 coordinator just doesn't keep deleted nodes' certificates revoked; v0.3.3
clients keep the v0.3.3 retry and DNS behavior.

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
   hold until the clock catches up or the lease expires; v0.4.0 retries with the error backoff
   (v0.3.3 retried at once). A clock that ran ahead and was corrected is recovered from at once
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
11. **A strict renewal doesn't revoke the superseded certificate** for relays and zeropoint
    (03 §7).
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

- v0.1.x and v0.2.x client and coordinator internals are not specified; only v0.4.0's behavior
  toward them.
- `zeropoint` itself is described only as far as client and coordinator must serve it, plus the
  behavior changes that affect them.
- The web UI's HTML/CSS is informative; its routes, cookies, and WebAuthn ceremonies are normative
  (02 §8).
