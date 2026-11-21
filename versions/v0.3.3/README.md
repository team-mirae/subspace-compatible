<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.3.3 — interface contract

This directory specifies every externally observable interface of subspace **v0.3.3**: wire
formats, HTTP APIs, cryptographic protocols, certificate profiles, timers, local interfaces and
the behavior each component must exhibit so that an independently built client, coordinator or
relay interoperates with the real v0.3.3 implementations of the other two.

v0.3.0, v0.3.1 and v0.3.2 were released without a contract. This one describes everything that
changed since [v0.2.1](../v0.2.1/README.md); §4 summarizes it.

## 1. Release identity

| Item | Value |
|---|---|
| Version string | `v0.3.3` (linked into `core.Version`) |
| Upstream commit | `b5a5b7a` ("subspace ping, subspace evict-ssh, keepalives for subspace ssh") |
| Released | 2026-11-21 (manifest `created` 06:08:05Z), signed client manifest (Ed25519 + ML-DSA-65), see [10](10-release-and-update.md) |
| Toolchain | Go 1.27.1, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.3.3"` |
| Git tag | none (the latest upstream tag is `v0.1.4`) |

Reproducibility was verified: building commit `b5a5b7a` with the flags above gives `subspace`
binaries byte-identical to the signed release.

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `632445bb89694fa55025cfc61cd5fa3d9dcb23ef61c5a32fa070e1cda27f099c` |
| `subspace` | linux/amd64 | `8de45c24f73b94fb924b03ba44dde17170c9021bec0b2c5caff260a96e70c244` |
| `subspace` | linux/arm64 | `02e6b2716d00b41c501e6ab882a5f2a133169d01ddce22a7c05bca72c13aeca2` |
| `hyperspace` | linux/amd64 | `514c2fc15cca0b097e928dbf020a7c10c0c1279b3e4f84969e93e655bd1ed635` |
| `hyperspace` | linux/arm64 | `025d9f5fdfebeceb1c6b43a0f15c3b977a74a9dcc0e4430bf88d08256f6b01ab` |
| `relay` | linux/amd64 | `60ee16db91abbf8c3e3dcca57f277926b1bc9cfe8fd25911f99dcc4dc9a5d388` |
| `relay` | linux/arm64 | `0041af8fb53087a6c20dc77e729132b7a4de72821b044df870c22e41b8453fca` |

Only the `subspace` binaries are in the signed update manifest; `hyperspace` and `relay` are
deployed by hand, and the hashes above are of builds of `b5a5b7a`, not of whatever a given
deployment runs.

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
| — | [vectors/release](vectors/release/) | The real signed v0.3.3 manifest and both signatures |

## 3. What to read to build one component

All three: **00, 01** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps) |
| **Coordinator** (`hyperspace`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (version selection) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real v0.3.3 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`) differ from what v0.3.3 does; this contract follows
the code. Mixed-version behavior toward v0.2.x components is in each chapter's interop notes and
in the new sections 09 §8, 11 §9 and 12 §12.2.7.

## 4. Changes since v0.2.1

Several changes are not compatible with v0.2.x (marked **breaking**). Upgrade order:
**coordinator first, then relays, then clients**.

### 4.1 Transport, trust and enrollment

| Component | Change | Where |
|---|---|---|
| Coordinator | **Breaking.** A mesh TLS certificate for `hyperspace.<mesh_domain>`, issued directly by the root (ECDSA P-256, key only in memory, 30 days, reissued at start and when ≤10 days remain), chosen by SNI; other names get the public `control_host` certificate. Optional `serve -node-api-mesh-only` answers 421 to node and relay API calls without the mesh SNI | 01 §3.8, §5.1; 03 §2.1; 13 §13.8 |
| Client, relay | **Breaking.** After enrollment they reach the coordinator only by the pinned root with SNI `hyperspace.<mesh_domain>`: no system roots, `--ca` only at enrollment | 01 §5; 03 §2.1; 08 §4.6 |
| All | Coordinator fingerprint (SHA-256 over a label, root DER and coordinator key; 8 groups of 4 hex digits) in `EnrollStartResponse.fingerprint`, on the approval page and printed by `up` / `relay enroll`; a mismatch refuses to pin | 01 §8.6; 02 §3.7 |
| Coordinator | Device approval: `/device` carries no code, the user types it; `POST /api/device/lookup`; the page warns when the device is on a different network | 02 §3.5, §5.1 |
| Coordinator | `enroll/start` validates `os`, `arch`, `datapath`, `client_version`; per-address rate limit and pending-request caps; ceremony table eviction and shared per-address limits; more realistic decoy credentials; sign-in redirects limited to four paths | 02 §3.4–3.6, §6.2–6.3, §7.6, §8.4 |
| Coordinator | IP name constraints on new roots (`mesh_cidr`) and on all new intermediates | 01 §2, §3.1–3.2 |

### 4.2 Revocation and certificates

| Component | Change | Where |
|---|---|---|
| Coordinator | `revoked_serials` covers inactive nodes' node and service certificates and every certificate retired by `node transfer`, `node demote` or a non-strict renewal; sent in the network map, `RelaySyncResponse` (in its version digest) and `GateConfig`. New node fields `node_cert_not_after`, `service_certs[]` (≤64 unexpired), `revoked_certs[]` | 01 §7; 04 §4; 08 §4.3; 13 §13.2.8 |
| Client | Refuses relay TLS certificates in `revoked_serials`; checks renewed and service certificates (non-empty chain, same key, dNSName) | 01 §3.4, §3.6, §5.3; 07 §5.1 |
| Relay | Refuses registrations with a revoked certificate and drops live ones | 07 §5.3; 08 §7 |
| zeropoint | Refuses upstream certificates in `GateConfig.revoked_serials` | 01 §5.4; 11 §2.1 |
| Coordinator | Renewal refused with 429 until 3.5 days before NotAfter (unless non-strict or renamed); per-node rate limits on renew, service-cert, ssh-cert, ssh-host-cert | 01 §9; 03 §3.1, §7 |

### 4.3 Network map, filter and datapath

| Component | Change | Where |
|---|---|---|
| Client | Discards a verified map whose `issued` is earlier than the held one (until the lease expires or a 401) | 04 §10; 03 §5.6 |
| Client | Packet filter: new connections only to the node's own `mesh_ip4`, nothing new forwarded (kernel `forward` chain: established/related only); flows the new rules disallow are cut on rule change; stricter TCP tracking and fair eviction | 04 §13; 05 §9 |
| Client | Linux nodes behind NAT default to the userspace datapath (`-kernel` to override) | 05 §8 |
| Client | Mesh DNS: domains validated before any hook runs; systemd-resolved used only when lookups really go through it; hook checked every 2 s | 04 §14.2; 05 §10 |
| Coordinator | Endpoint candidates: per-observer cap and round robin; relay-observed mappings of endpoint-independent NATs offered; reported endpoints filtered; IPv4 allocation round robin (`last_ip4`) | 04 §1, §6; 03 §5.1 |
| Coordinator | Map version follows the last state-changing commit (journal-only commits wake no one) | 03 §5.5; 13 §13.3.1 |
| Client | Status reports `mesh_ip6` (still never allocated) | 05 §5.2; 12 §12.2.5 |

### 4.4 PQ and relays

| Component | Change | Where |
|---|---|---|
| Client | **Breaking toward v0.3.0+ peers only.** v2 Init wrapped in InitAuth (type 7): timestamp and HMAC under a key from the two WireGuard keys, checked before ML-KEM work, ±2 min, strictly newer per peer. Copies of a sealed Init on other paths get the cached Resp2 | 06 §3.4, §7.2, §7.4–7.5 |
| Relay, client | **Breaking.** `relayproto` wire version `SR\x02`: session counters and MACs on every UDP frame, 1024-frame replay windows, MAC'd Deliver/Status, padded Echo, authenticated Punch/PunchAck with a separate punch key; unauthenticated frames get no answer | 07 §3, §6–8, §13 |
| Relay | Pre- and post-handshake connection budgets, per-source and per-node rate limits, `RELAY_NODE_SHARE` (default 25 %) of the daily cap per node | 07 §5.1, §8.4, §9; 12 §12.4 |
| Client | Drops relay deliveries from non-peers; `resume_at` capped at 25 h; new tickets registered before the old registration closes; punched endpoint kept while the peer still relays; IPv4 senders unmapped before matching punch acks | 07 §7, §8.3, §10, §11 |

### 4.5 SSH, local interfaces, zeropoint, update

| Component | Change | Where |
|---|---|---|
| Coordinator | User certificates bound to their target (`<login>@<fqdn>`, plain login added only for targets that may still need it) and to the source's mesh address (`source-address`); only `permit-pty` unless policy sets `ssh_forwarding`; ≤16 pending touch approvals per source | 09 §3.1, §4.2 |
| Client | Managed sshd and `setup-host` accept only certificates for this host; built-in sshd keepalives (`ClientAliveInterval 30`, `ClientAliveCountMax 480`); `subspace ssh` checks the coordinator's answer and adds `ServerAliveInterval=20`, `ServerAliveCountMax=90` after the caller's options | 09 §5–6 |
| Client | Control socket authorizes by peer credentials (root-only operations listed); gate-only socket for zeropoint; new commands `subspace ping`, `subspace evict-ssh`; new daemon flags `-kernel`, `-gate-socket`, `-gate-group` | 11 §3; 12 §12.1–12.2 |
| zeropoint | Gate socket by default; Host validation, canonical paths, header stripping, `X-Forwarded-*`, host-only cookies, per-/64 limits | 11 §3–7 |
| Client | Update refuses a manifest older than the running version | 10 §6 |
| Coordinator | `audit` and `sshlog` moved to a rotated on-disk journal; backups carry journal frames | 13 §13.3–13.5 |

## 5. Interop hazards worth knowing first

These are collected from the chapters; each is detailed where cited.

1. **Upgrade the coordinator first.** v0.3.3 clients and relays can't complete TLS with a
   coordinator that doesn't serve the mesh certificate (v0.2.x): no 401, they just fail closed
   after the 24 h lease. A v0.3.3 client release published on a v0.2.x coordinator installs and
   then cuts the node off, with no way to fetch a rollback (01 §5, 03 §2.1, 08 §4.6).
2. **`relayproto` v1 and v2 don't interoperate, silently.** Registration (JSON over TLS) still
   succeeds, so a relay of the other generation counts as usable, but every frame is ignored;
   relaying and hole punching between v0.2.x and v0.3.3 don't work, and the coordinator doesn't
   filter relays by version (07 §13).
3. **PQ needs clocks within 2 minutes** between v0.3.x peers (InitAuth), and a peer wrongly shown
   as ≥ v0.3.0 (or a v0.2.x `dev` build) can't complete PQ with v0.3.3 (06 §7.2, §7.5).
4. **Coordinator clock stepping back.** v0.3.3 clients refuse maps issued earlier than the one
   they hold, and retry at once with no backoff until the clock catches up or the lease expires
   (04 §10, 03 §5.6).
5. **Byte-exact JSON for signatures** (unchanged): the enrollment signature covers Go's
   `encoding/json` re-encoding of the request (02 §3, 00 §7).
6. **Leases are not refreshed on an idle mesh** (unchanged): after 24 h with no change, clients
   fail closed until the next map arrives (03 §6).
7. **Mesh IPv6 is not in use, now strictly**: no IPv6 mesh address is allocated, and the v0.3.3
   filter drops anything new not addressed to `mesh_ip4` (04 §13, 05 §5.2).
8. **Expired node certificates fail the TLS handshake** (unchanged), so a node offline for more
   than 7 days can't renew and must re-enroll (01 §5, 03 §7).
9. **Relays lose the coordinator after their first certificate renewal** (still not fixed): the
   pooled TLS connection keeps presenting the retired certificate until the relay restarts
   (08 §4.6).
10. **Deleted nodes' certificates are in no revocation list**: `node delete` removes the record
    that `revoked_serials` is built from, so the node and service certificates stay usable at
    relays and zeropoint until they expire, up to 7 days (01 §7).
11. **A strict renewal doesn't revoke the superseded certificate** for relays and zeropoint
    (03 §7).
12. **Plain-login SSH certificates** still open every legacy host in the tranche while any
    pre-v0.3.0 node or old `setup-host` drop-in remains, and right after a coordinator restart
    (09 §3.1.1, §8).
13. **Group members lose commands**: `logout`, enrolling `up`, `cert issue`, `ssh server on/off`
    and installing an update now need root, judged by peer credentials (12 §12.2.1).
14. **Docker-published host ports** are unreachable over the mesh on the kernel datapath (no new
    forwarding) but reachable on userspace (04 §13, 05 §9).
15. **One invalid search domain disables mesh DNS routing**, and an upper-case `mesh_domain` is
    refused (04 §14.2).
16. **Fixed since v0.2.1**: IPv4 hole punching on the userspace datapath now completes (07 §10);
    map versions after a coordinator restart (fixed in v0.2.1) stay fixed.

## 6. Scope limits

- v0.1.x and v0.2.x client and coordinator internals are not specified; only v0.3.3's behavior
  toward them.
- `zeropoint` itself is described only as far as client and coordinator must serve it, plus the
  behavior changes that affect them.
- The web UI's HTML/CSS is informative; its routes, cookies, and WebAuthn ceremonies are normative
  (02 §8).
