<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.4.2 — interface contract

This directory specifies every externally observable interface of subspace **v0.4.2**: wire
formats, HTTP APIs, cryptographic protocols, certificate profiles, timers, local interfaces and
the behavior each component must exhibit so that an independently built client, coordinator or
relay interoperates with the real v0.4.2 implementations of the other two.

v0.4.2 is a client bug-fix release on top of [v0.4.1](../v0.4.1/README.md): every wire format,
endpoint, certificate profile and message is unchanged, and the coordinator and relay code are
unchanged apart from the version string. §4 lists what changed; for earlier changes see
[v0.4.1](../v0.4.1/README.md#4-changes-since-v040), [v0.4.0](../v0.4.0/README.md#4-changes-since-v033)
and [v0.3.3](../v0.3.3/README.md#4-changes-since-v021).

**Release status:** the v0.4.2 client is published (signed manifest, `created` 2026-11-21T06:57:27Z).
The live coordinator runs the v0.4.1 build, which behaves identically.

## 1. Release identity

| Item | Value |
|---|---|
| Version string | `v0.4.2` (linked into `core.Version`) |
| Upstream commit | `9022e51` ("sshd: don't wait on open sessions when stopping the managed sshd") |
| Released | 2026-11-21 (manifest `created` 06:57:27Z), signed client manifest (Ed25519 + ML-DSA-65), see [10](10-release-and-update.md) |
| Toolchain | Go 1.27.1, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.4.2"` |
| Git tag | none (the latest upstream tag is `v0.1.4`) |

Reproducibility was verified: building commit `9022e51` with the flags above gives `subspace`
binaries byte-identical to the signed release.

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `be1ea87efcc8260bbbcc173776168dfb1cca6fcbefca8e27f7e22582730f00a9` |
| `subspace` | linux/amd64 | `ad46acae55716df5c704209ef99e2771462b5ba5047d26a5adea6bcc1742af3f` |
| `subspace` | linux/arm64 | `b2d653222bac70f7d6e46c787a999c27b1b06db44e83ff4e5461eef757dad5d2` |
| `hyperspace` | linux/amd64 | `98c5cada4e9e2acec1bcbb1e929bee14199b2ae8664cb1cc3f35eac266fd662f` |
| `hyperspace` | linux/arm64 | `326c9189f166d91e112cd2362c0ead0a1d804a11786eed7b429d9fce580cb719` |
| `relay` | linux/amd64 | `2f3e44db3e52f64f5bf340c63acc27b246fee3ce14c90fd0cd75223400130a1f` |
| `relay` | linux/arm64 | `fe094b3c56aed94186399511ad38e87be587d7e079356e59351be6707c3248ec` |

Only the `subspace` binaries are in the signed update manifest; `hyperspace` and `relay` are
deployed by hand (the live coordinator runs the v0.4.1 build).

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
| — | [vectors/release](vectors/release/) | The real signed v0.4.2 manifest and both signatures |

## 3. What to read to build one component

All three: **00, 01** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps) |
| **Coordinator** (`hyperspace`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (version selection) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real v0.4.2 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`) differ from what v0.4.2 does; this contract follows
the code. Mixed-version behavior toward v0.2.x components is in each chapter's interop notes and
in the new sections 09 §8, 11 §9 and 12 §12.2.7.

## 4. Changes since v0.4.1

| Component | v0.4.1 | v0.4.2 | Where |
|---|---|---|---|
| Client | The daemon treated "built-in sshd's stderr closed" as "sshd exited". Session processes keep that stderr open, so with any inbound session open, stopping sshd hung while holding the daemon lock: every CLI call, `down`, quarantine and the re-exec of `subspace update` hung, and the update rolled back. Affects daemons not run under systemd (macOS, and Linux run by hand) | sshd's exit is awaited separately; open sessions no longer block stopping it | 09 §5.5 |

**Updating from v0.4.1 or earlier** is performed by the old daemon, which still has the bug: on
an affected node, close inbound sessions to the built-in sshd first, or start the update detached
with a long timeout (`sudo nohup subspace update --timeout 15m &`) and then end the session, so
the stop completes and the new version comes up within the timeout.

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
    to the built-in sshd is open** (fixed in v0.4.2, but the old daemon performs the update; §4).

## 6. Scope limits

- v0.1.x and v0.2.x client and coordinator internals are not specified; only v0.4.2's behavior
  toward them.
- `zeropoint` itself is described only as far as client and coordinator must serve it, plus the
  behavior changes that affect them.
- The web UI's HTML/CSS is informative; its routes, cookies, and WebAuthn ceremonies are normative
  (02 §8).
