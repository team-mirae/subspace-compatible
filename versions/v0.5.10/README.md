<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.10 — interface contract

This directory specifies every externally observable interface of subspace **v0.5.10**: wire
formats, HTTP APIs, cryptographic protocols, certificate profiles, timers, local interfaces and
the behavior each component must exhibit so that an independently built client, coordinator or
relay interoperates with the real v0.5.10 implementations of the other two.

v0.5.10 is the tenth release after [v0.5.0](../v0.5.0/README.md). v0.5.1 – v0.5.9 have no
contract of their own; §4 lists every change since v0.5.0 by the release it arrived in, and §4.1
collects the ones a compatible implementation has to act on for security. Most of the range is
four rounds of security fixes (v0.5.2 – v0.5.8). Wire additions are optional and negotiated
(capabilities, not version numbers), with three exceptions: the PQ exchange v1 and the
unauthenticated PQ Init are gone, TLS 1.3 is required toward the coordinator, and a client
ignores mesh addresses outside the `mesh_ranges` its map carries (§5, hazards 1, 3 and 19).

**Release status:** tagged `v0.5.10` on 2026-12-04; client release signed (manifest `created`
2026-12-04T10:03:43Z; both signatures verified for this contract, see
[10](10-release-and-update.md) and [`vectors/release/`](vectors/release/)). The
coordinator offered this release to clients on 2026-12-04 (`subspace update -check` on a mesh
node). Which version the deployed coordinator itself runs was not checked for this contract.

## 1. Release identity

| Item | Value |
|---|---|
| Version string | `v0.5.10` (linked into `core.Version`) |
| Upstream commit | `c1d59c4` ("Merge pull request #36 from team-mirae/fix/cli-own-public-ip") |
| Released | 2026-12-04: tag `v0.5.10`; signed client manifest (Ed25519 + ML-DSA-65, `created` 10:03:43Z), see [10](10-release-and-update.md) |
| Toolchain | Go 1.27 (rebuilt for this contract with Go 1.27.4), `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.10"` |
| Git tag | `v0.5.10` (upstream also tags `v0.5.8` = `f90ed2f` and `v0.5.9` = `f15745c`; v0.5.1 – v0.5.7 are not tagged) |

Reproducibility was verified: building commit `c1d59c4` with the flags above gives all nine
binaries byte-identical to the build the signed manifest was made from (the three `subspace`
hashes are those in the manifest).

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `8a2e53275bd19b48d3865218d91bbe4a119082ac9a0c34fa3ee36d2f715cddc2` |
| `subspace` | linux/amd64 | `bc3161c7c47f4738008290a08947bc6771d0689b25a92257f12c65e1cf014b30` |
| `subspace` | linux/arm64 | `c83348e4b9022ac799d2dac26fcaad5c3e3c691df60e41a74277800967b02bda` |
| `hyperspace` | linux/amd64 | `9ad6d5fa341a8be200ee456e8c861d4d6c613ea462d1187b35d8e1c5394bd63b` |
| `hyperspace` | linux/arm64 | `7a5c846dda4812caa7ef2bd53a82976cca8ff047334a9c03a77ec38618f62ab8` |
| `relay` | linux/amd64 | `a5d5e3908006c6aec4b2e1ef0e65dcf722faf894365b8a883b05d9723cda7889` |
| `relay` | linux/arm64 | `f3f13cf0c3da071f5d2b1540765261bf361215b657c2ec40c71af8804296b55c` |
| `zeropoint` | linux/amd64 | `669e8f1197208a43ad6a27c2f4c777f0d67645f0ea457342b688e883f76d64a7` |
| `zeropoint` | linux/arm64 | `a23ac61f43c7b79c518ac4e70653db208af128cf6fbb508aa94c4816899ffe85` |

Only the `subspace` binaries are in the signed update manifest; `hyperspace`, `relay` and
`zeropoint` are deployed by hand. From v0.5.8 a manifest may also list clients built elsewhere
from this contract (10 §7.3).

**Which release a change arrived in.** Upstream tags only v0.5.8, v0.5.9 and v0.5.10. For the
rest this contract uses: v0.5.1 = PR #20 (named in upstream's spec); v0.5.2 – v0.5.5 = PRs
#21 – #28, whose individual releases are not recorded (only "PQ v1 removed in v0.5.5" is, in a
source comment); v0.5.6 = PR #29 (inferred: the only merge between v0.5.5 and v0.5.7); v0.5.7 =
PR #30 (named in upstream's spec).

## 2. Documents

| # | Document | Contents |
|---|---|---|
| 00 | [Overview](00-overview.md) | Architecture, trust model, key inventory, naming, identifiers, wire encoding conventions, HTTP conventions, capabilities and version gates |
| 01 | [PKI](01-pki.md) | CA hierarchy, every certificate profile (incl. the coordinator mesh TLS certificate), every TLS connection, node certificate standing (current, previous, renew-only), coordinator fingerprint, revocation, non-X.509 signing keys, key sealing |
| 02 | [Enrollment and web](02-enrollment-and-web.md) | Device-code enrollment (typed code, fingerprint), WebAuthn relying party, bound ceremonies, sessions, registration links, rate limits, listener limits, full web HTTP surface |
| 03 | [Node API](03-node-api.md) | Every node-facing `/api/v1` endpoint, SNI and mesh-only mode, per-node rate limits, sync long-poll, sync capabilities (report and ML-KEM keys by hash), renewal, service certificates, client sync loop |
| 04 | [Network map and policy](04-netmap-and-policy.md) | How the coordinator builds each node's map; how the client applies it: map ordering, mesh ranges, reply-only peers, session tokens, packet filter, mesh DNS and overrides |
| 05 | [Datapath](05-datapath.md) | WireGuard conformance, interface, ports, peers, roaming, PSK installation, restarted peers, kernel vs userspace, the mesh-address guard, sleep and network changes |
| 06 | [PQ PSK exchange](06-pq-psk.md) | ML-KEM-768 PSK exchange (v2 with authenticated Init; v1 removed), byte layouts, key schedule, "SQ" UDP framing in two sizes, engine timers and budgets, test vectors |
| 07 | [Relay protocol](07-relay-protocol.md) | `relayproto` v2 frames and MACs, confirmed bindings, tagged punch probes, node↔relay TLS and UDP, replay windows, tickets, caps and limits, client path selection |
| 08 | [Relay ↔ coordinator](08-relay-coordinator.md) | Relay tranche, relay enrollment, `/api/v1/relay/sync`, ticket key, per-relay ticket bundles, served tranches, denylist, revoked serials, relay state and CLI |
| 09 | [SSH](09-ssh.md) | SSH CAs, target- and source-bound user certificates, forwarding policy, host certificates, touch approval bound to the request, the touch window, managed sshd, `subspace ssh` |
| 10 | [Release and update](10-release-and-update.md) | Signed manifest, compiled-in release keys, version ordering, update endpoints and flow, downgrade refusal, externally built clients |
| 11 | [zeropoint](11-zeropoint.md) | Gate config and its long-poll, gate-only socket, assertions, `/zp/authorize`, the daemon `gate` call |
| 12 | [Local interfaces](12-local-interfaces.md) | CLIs of all three binaries, daemon control socket with its authorization and bounds, `Status` (incl. `public_addr`), state files, service units |
| 13 | [Coordinator internals](13-coordinator-internals.md) | Data model, store and journal, `init`, migrations, admin commands, KEK, backups and restore, ACME, background jobs, IP allocation |
| — | [vectors/pqpsk](vectors/pqpsk/) | Deterministic PQ PSK test-vector generator (v2, InitAuth, both fragment sizes) and expected output |
| — | [vectors/relayproto](vectors/relayproto/) | Independent builder for every `relayproto` v2 frame (incl. BindCheck, BindAck, Punch2), the punch key and tags, checked against upstream |
| — | [vectors/release](vectors/release/) | The real signed v0.5.10 manifest and both signatures |

**Vectors.**

- `pqpsk`: regenerated. The v0.5.0 generator no longer builds against upstream (v1 is gone).
  Every v2 and InitAuth value of the new output is byte-identical to v0.5.0's; the v1 values
  are removed; two-fragment frame heads are added.
- `relayproto`: every v0.5.0 vector holds unchanged (the v0.5.0 generator run against `c1d59c4`
  prints the v0.5.0 output). Vectors for BindCheck, BindAck, punch tags, Punch2 and the replay
  window at 2⁶⁴−1 are added.
- `release`: the signed v0.5.10 manifest from the upstream release directory. With upstream
  `release.Verify` both signatures verify, and each single-bit flip of the manifest or of either
  signature is rejected.

Both generators reproduce their `expected-output.txt` against `c1d59c4` (`go run .` in the
vector directory, with `go.mod`'s `replace` pointing at an upstream checkout).

## 3. What to read to build one component

All three: **00, 01** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps) |
| **Coordinator** (`hyperspace`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (which peers get an exchange) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real v0.5.10 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`) differ from what v0.5.10 does; this contract follows
the code. Mixed-version behavior is in each chapter's interop notes and in 00 §9, 03 §9, 06 §10,
07 §13.1, 08 §10, 09 §8, 11 §9 and 12 §12.2.7.

## 4. Changes since v0.5.0

Grouped by release. "Where" names the chapter section that specifies the change.

### v0.5.1

| Component | Change | Where |
|---|---|---|
| Coordinator, Client | DNS records may name any domain outside the mesh domain (an override answers for the name and every name under it and is never forwarded); the literals `0.0.0.0` and `::` block a name. `hyperspace dns` takes a single label, or a name ending in a tranche name, as relative to the mesh domain | 04 §5.1, §14.1; 13 §13.2.16, §13.6.11; 12 §12.3.6 |

### v0.5.2 – v0.5.5

| Component | Change | Where |
|---|---|---|
| Client, Coordinator | Peer observations are sent and stored sorted, so a reordered list is no change; maps for one node are paced (burst 30, then one per 3 s), never refused | 03 §3.1, §5.2–§5.4; 04 §6.1 |
| Client | PQ exchange: crossing exchanges end with one PSK (extended tie-break) | 06 §7.3–§7.5 |
| Client | **PQ exchange v1 removed (v0.5.5)**: message types 1 and 2 are never sent and are dropped on receipt; clients older than v0.2.0 get no PSK | 06 §1, §3, §7.2, §10 |
| Client | Userspace filter: ICMP errors pass only as the answer to something this node sent; echo flows are per direction | 04 §13.1–§13.2 |
| Client | Userspace datapath: connections survive a daemon restart or update (flow table handed over in `flows.json`, at most 2 min old, re-judged before use) | 04 §13.1–§13.2; 05 §9; 12 §12.5.1 |
| Relay, Client | The replay window terminates at counter 2⁶⁴−1 | 07 §3.12 |
| Client CLI | `status` and `peers` have a styled form on a terminal; the plain form is kept when piped. Socket errors tell "no permission" from "not running" | 12 §12.1.5, §12.2.2 |
| Client CLI | `subspace update` ends the mesh SSH session it runs in, after printing the outcome | 10 §6.2; 09 §5.7; 12 §12.1.10 |

### v0.5.6

| Component | Change | Where |
|---|---|---|
| Coordinator | New maps and new gate and relay configurations at the instant a pinhole, a route's review date or a node's keys expire | 03 §5.5; 04 §7.5; 13 §13.9 |
| Coordinator | A node's own report changes other nodes' maps at most 20 times, then once per 30 s (held back, not refused); `relay/sync` is rate limited per relay (30, then one per 2 s) and validates `day` | 03 §3.1, §5.3; 04 §6.1; 08 §4.1 |
| Coordinator | `ssh-cert` answers alike for an unknown target and one the caller may not see | 09 §4.1 |
| Client | Linux: the mesh address answers only on the mesh interface; kernel datapath: cut connections stay cut both ways (conntrack mark bit 30) | 05 §9, §9.1; 04 §13.1, §13.3 |
| Relay | A full pre-handshake budget makes room instead of refusing | 07 §5.1 |
| zeropoint | Only WebSocket upgrades are forwarded as upgrades | 11 §7 |

### v0.5.7

| Component | Change | Where |
|---|---|---|
| Client, Relay | Enrollment is refused when the coordinator sends no fingerprint; `subspace up --fingerprint` and `relay enroll --fingerprint` compare an expected one before a code is shown; `Status.coordinator_fingerprint` | 02 §3.7; 01 §8.6; 12 §12.1.3, §12.4.3 |
| Coordinator | Map field `mesh_ranges`; reported endpoints with a zone or inside the mesh are dropped | 04 §3, §6.1, §8.1 |
| Client | Failing closed keeps mesh traffic and names inside: on lease expiry or 401 the map's "closed form" stays applied (address, mesh ranges routed to the tunnel, mesh names answered NXDOMAIN) | 03 §6.2–§6.3; 04 §12.6, §14.4; 05 §5.4 |
| Coordinator | Every node endpoint is rate limited per node; one waiting sync per node; a map is re-sent only when changed, when not held, or at half lease (12 h) | 03 §3.1, §5.4–§5.5; 10 §4; 11 §2 |
| Coordinator | SSH user certificates carry exactly one principal, `<login>@<target FQDN>`; the plain-login fallback is gone | 09 §3.1.1, §8 |
| Client | Managed sshd never starts without a binding FQDN; `ssh setup-host` requires it and writes `AuthorizedPrincipalsFile none` | 09 §4.3, §5.4–§5.6; 12 §12.1.9 |
| Client | PQ retries back off (three attempts 5 s apart, then doubling to 5 min) | 06 §7.1, §7.4 |
| Client | A relay can't block or exhaust the node: bounded stream queue with deadlines, NotRegistered/Denied believed only for a peer just sent to, silent relays passed over | 07 §7, §11.3–§11.4 |
| Relay | Reconnects to the coordinator after renewing its certificate | 08 §4.6; 03 §7.1 |
| Publishing | Release signing only as an MFA-gated release role (keys unchanged) | 10 §7.3 |

### v0.5.8

| Component | Change | Where |
|---|---|---|
| All | **TLS 1.3 only** on the coordinator's listener and in the client's and relay's pinned connections; connection caps (1024 per listener, 64 per client address); 15 s for a request body | 01 §5.1; 02 §8.5; 03 §2.1, §3; 13 §13.8 |
| Coordinator, Client, Relay | Node certificates: current, previous (until the new one is first used, plus 1 min) and renew-only (expired up to 30 days, retired, superseded); 409 means "renew, then repeat"; a repeated renewal returns the same chain; all of a node's certificates are revoked or retired with it | 01 §5.2, §7, §9; 03 §2.2–§2.3, §7; 13 §13.2.8, §13.2.19 |
| Client | The sync loop never ends on a 401 (fails closed, retries with backoff); one renewal at a time, saved before first use; a certificate for another key is refused | 03 §6.1, §7.1; 01 §3.4; 02 §4.3 |
| Coordinator, Client | Sync capabilities (`caps`, `Subspace-Sync-Caps`): the report by hash (`report_hash`, 428) and ML-KEM keys by hash (`mlkem_static_sha256`, `need_kem`, keys kept in `state.json`) | 03 §5.1.1–§5.1.3; 04 §5.3, §10.1; 12 §12.5.1 |
| Coordinator, Client | Session token `instance`: a peer whose daemon started over (or was updated) is re-keyed at once, and the side that sees it starts the handshake | 03 §5.1; 04 §5.4, §12.5; 05 §7.4; 06 §7.9 |
| Coordinator | Reply-only peers get bare entries (keys and mesh addresses only) between two nodes that send a token; `hyperspace serve -withhold-from-old-clients` for all pairs | 04 §5.2; 00 §9; 12 §12.3.3 |
| Coordinator | Observations confirm an address a node reported and never add one; IPv4 mapped candidates only on the node's sync address; candidate order changed | 04 §6.2–§6.3 |
| Client | Mesh addresses are held to validated private `mesh_ranges`; underlay endpoint choice rewritten; keepalive only behind NAT toward peers that may open connections | 04 §11, §12.1, §12.4; 05 §5.2–§5.6 |
| Client | MTU 1280 on every platform; ICMP unreachable for mesh addresses no peer has; userspace handshake handling (cookie replies, crossings, mac1-only load); a fail-closed PSK ends the peer's sessions | 05 §2.1, §2.4, §5.3, §7.3 |
| Client | Sleep, wake and network changes are noticed and acted on at once; leases and ages count sleep; failed applies and tunnel starts are retried | 05 §11.1–§11.2; 03 §6.3, §6.5 |
| Client | PQ: every Init is authenticated (a bare Init2 is neither sent nor answered); two-fragment form toward peers on v0.5.8 or later; either side rotates; never left to a relay alone; per-peer relay budgets; bounded reassembly and copies | 06 §3.4, §6.1–§6.2, §7 |
| Relay, Client | New frames BindCheck/BindAck (capability `bind-check`: UDP delivery only to a confirmed address) and Punch2 (tagged, timed probes); `RELAY_REQUIRE_BIND_CHECK` | 07 §3.13–§3.14, §5.6, §6.5, §10.1 |
| Coordinator, Relay, Client | One ticket bundle per relay (`relay_tickets`, `Tickets.relay`); relays learn the tranches they serve (`serves`); deleted nodes' keys stay denylisted for 24 h (tombstones) | 08 §4.3, §6, §7; 07 §5.3, §5.7; 04 §7.1–§7.2 |
| Relay, Client | Relay TLS needs the relay's name as SNI; registrations are kept across maps; accept pacing; path selection by traffic | 07 §5.1, §11.2, §11.7–§11.8 |
| Coordinator | Relay sync and gate config `version` are content digests (equality only, full uint64) | 08 §4.3–§4.4; 11 §2.1; 00 §7 |
| Coordinator, Client, zeropoint | Gate configuration is a long-poll (`GateConfigRequest`, 204; daemon `gate` call with `known_version` / `unchanged`); routes gain `cross_origin` and `compress`; rate, jail and methods are validated | 11 §2–§3; 12 §12.2.3–§12.2.4; 13 §13.2.10 |
| zeropoint | Cross-origin check on non-public routes, limits per route and client, body and stall limits, header and path hardening; upgraded connections end with session, route or lease | 11 §7 |
| Coordinator (web) | SSH touch approval is a WebAuthn assertion bound to the one request (`/api/ssh/approve/begin`); sign-in hardening (ceremony caps, decoys, uniform failures); per-user limits; key caps; `/healthz` 503 | 09 §4.2.1; 02 §6.2–§6.6, §6.11, §7.6–§7.7, §8.2 |
| Coordinator | Enrollment doesn't enumerate tranches or names; a foreign `Origin` is refused; 100 nodes per user | 02 §3.4, §5.3; 13 §13.2.8 |
| Coordinator | Policy: nothing opens out of a gate tranche but a route; only the empty `restrict_scope` is no restriction; `ssh_as` and requested principals are login names | 04 §2; 09 §3.1.1 |
| Coordinator | Store: unwatched tables; tables `tombstone`, `renewal`, `restore`; backups `SSBK2` with sealed sequence and time, `restore -newer-than`; `serve` refuses a loose KEK or `.env`; the audit actor is the socket's peer; `node reauthorize`, `node restrict`, `route edit`; key-expiry warnings | 13 §13.2, §13.3.4, §13.5–§13.6; 12 §12.3 |
| Coordinator | Release binaries served gzip-compressed; old releases pruned; an SSH certificate that can't be recorded is logged and raises a health problem | 10 §4.2, §5; 09 §4.4 |
| Client | Control socket bounds (request size, time, callers); a pending enrollment's code is hidden from non-root callers; `up` during a pending enrollment is compared with it; `logout` ends it | 12 §12.2.2–§12.2.4, §12.1.3–§12.1.4 |
| Client CLI | Output from outside is escaped; root's files are written safely; `evict-ssh` pins pids; daemon flags `--log`, `--allow-dev-update`; new `Status` fields `key_warning`, `route_errors`, `guard_error` | 12 §12.1.2, §12.1.14, §12.2.5 |
| Client | Version ordering: a build after a release is newer than it; no update from a version that can't be ordered | 10 §3.1, §6 |
| Client | DNS: resolvers raced and probed, stub on UDP and TCP or not at all, bounded forwarding, hooks event-driven and restored at start | 04 §14 |
| Publishing | Upload over the mesh; `EXTRA_BINARIES` for clients built elsewhere (hash required); `zeropoint` built too | 10 §7 |

### v0.5.9

| Component | Change | Where |
|---|---|---|
| Coordinator | SSH touch window: one touch covers further certificates for the same source node, target node and login for 10 minutes after the last one, one hour at most | 09 §4.2.2 |
| Coordinator | `hyperspace backup` prints the new file's path and nothing else; `hyperspace.service` starts after `time-sync.target` | 13 §13.3.4; 12 §12.3.6, §12.6.3 |
| Publishing | Signing from the command line with a YubiKey touch (`scripts/release-mfa.sh`) | 10 §7.3 |

### v0.5.10

| Component | Change | Where |
|---|---|---|
| Client | `Status.public_addr`: the address the coordinator sees this node at (the map's `self.public_addr`) | 12 §12.2.5 |
| Client CLI | `public address …` line in `subspace status` and `subspace peers`: each address with who sees the node there (`coordinator`, `relay <name>`) | 12 §12.1.5 |

### 4.1 Security-relevant changes

What an implementation built from the v0.5.0 contract has to pick up. Each item names the
component bound; the cited section has the exact rule. Where an older peer leaves a hole open,
the item says so.

**Client**

1. MUST NOT send or answer the PQ exchange v1 (v0.5.5), and MUST wrap every Init in InitAuth and
   ignore a bare Init2 (v0.5.8) (06 §8). A pre-v0.3.0 peer therefore gets no PSK.
2. MUST follow the extended PQ tie-break, or crossing exchanges leave two PSKs (v0.5.2 – v0.5.5;
   06 §7.3).
3. MUST refuse to enroll without a coordinator fingerprint, and compare an operator-given one
   first (v0.5.7; 02 §3.7). MUST NOT store an enrollment or renewal result that is not for its
   own key (v0.5.8; 02 §4.3, 01 §3.4).
4. MUST ignore mesh addresses outside validated private `mesh_ranges` (v0.5.8), and MUST NOT use
   a mesh address as an underlay endpoint (v0.5.7) (04 §11, §12.4).
5. When failed closed MUST keep the mesh ranges routed to the tunnel and mesh names unresolved
   (v0.5.7); the lease MUST end by elapsed time even if the clock is set back (v0.5.8)
   (04 §12.6, §14.4; 05 §5.4).
6. MUST end a peer's WireGuard sessions when its PSK fails closed (v0.5.8; 05 §7.3, 06 §7.6).
7. MUST use a kept ML-KEM key only if its SHA-256 is the one the signed map names, and MUST NOT
   apply a map with a peer left without a key (v0.5.8; 03 §5.1.3, 04 §10.1).
8. MUST send `report_hash` only after an answered sync that listed `report-hash`: an older
   coordinator reads a bare hash as an empty report (v0.5.8; 03 §5.1.2).
9. MUST treat 409 as "renew, then repeat" and 401 as final for that certificate, without a tight
   loop (v0.5.8); MUST hold one sync open at a time (v0.5.7) (03 §2.3, §5.4, §6.1).
10. MUST speak TLS 1.3 to the coordinator, and MUST send the relay's identity as SNI to a relay
    (v0.5.8; 01 §5.1, §5.3; 07 §5.1).
11. Relay client (v0.5.8, except as marked): SHOULD negotiate `bind-check`; MUST accept an
    EchoReply only from the relay's address; MUST drop datagrams whose source is in the virtual
    relay prefix; MUST believe NotRegistered/Denied only for a peer it just sent to (v0.5.7)
    (07 §6.3, §6.5, §7, §10). A client that reports a release version of v0.5.8 or later MUST
    send and answer Punch2 and accept two-fragment PQ messages (07 §10.1; 06 §6.1).
12. Filter: a cut connection MUST stay cut both ways (kernel v0.5.6, userspace v0.5.8); ICMP MUST
    pass only as an answer (v0.5.2 – v0.5.5); on Linux the mesh address MUST NOT answer on other
    interfaces (v0.5.6) (04 §13.1; 05 §9.1).
13. Managed sshd and `setup-host` MUST NOT trust the tranche user CA without the
    `<login>@<fqdn>` binding (v0.5.7; 09 §4.3, §5.6).
14. Daemon socket: MUST NOT show a pending enrollment's code to an unprivileged caller, and MUST
    bound requests and callers (v0.5.8; 12 §12.2.2, §12.2.4). Update: MUST NOT take a release for
    an upgrade when its own version can't be ordered (v0.5.8; 10 §6.1).
15. DNS: MUST answer overrides itself (v0.5.1); MUST drop unusable `dns_upstreams`, and replies
    MUST match the question (v0.5.8) (04 §14.1, §14.3).

**Coordinator**

16. MUST NOT issue an SSH principal other than `<login>@<target FQDN>` (v0.5.7); MUST refuse a
    principal that is not a login name (v0.5.8); MUST answer alike for unknown and hidden targets
    (v0.5.6) (09 §3.1.1, §4.1).
17. MUST NOT accept a session, however fresh, as an SSH touch approval: the assertion is bound
    to the request and usable once (v0.5.8; 09 §4.2.1, 02 §6.11). A touch window, if implemented,
    is keyed by source node, target node and login, 10 minutes idle and one hour at most
    (v0.5.9; 09 §4.2.2).
18. MUST list every unexpired certificate of an inactive node in `revoked_serials` and retire
    all of a node's certificates on rename, transfer and demotion; MUST answer a repeated
    renewal with the certificate already issued (v0.5.8; 01 §7, §9; 03 §7; 13 §13.2.8).
19. MUST send `mesh_ranges` that cover every mesh address in a form clients accept (v0.5.7;
    04 §3). MUST make new maps when a pinhole, route review date or key expiry passes (v0.5.6;
    04 §7.5).
20. MUST NOT put more than keys and mesh addresses in a bare reply-only entry; observations
    MUST only confirm (v0.5.8; 04 §5.2, §6). Until `-withhold-from-old-clients` is set, a node
    that omits its token still gets full entries.
21. MUST keep a deleted node's WireGuard key on the relays' denylist for 24 h; ticket bundles
    are per relay (v0.5.8; 08 §6.1–§6.2).
22. Enrollment and sign-in MUST NOT tell existing tranches, names or users from others; a
    foreign `Origin` on `enroll/start` is refused; lookups, approvals and key use are rate
    limited per user (v0.5.8; 02 §3.4, §5, §6.6, §7.6).
23. Policy: nothing opens out of a gate tranche but a route; `*` does not lift `restrict_scope`;
    routes whose rate, jail or methods don't parse are not served; `compress` is public-only
    (v0.5.8; 04 §2, 11 §2.2).
24. Digest versions (relay sync, gate config) MUST differ whenever the configuration does, and
    are compared for equality only (v0.5.8; 08 §4.4, 11 §2.1).
25. Host commands take the audit actor from the socket's peer; `serve` refuses a KEK or `.env`
    others can change; a backup reader refuses an `SSBK2` file whose header doesn't match
    (v0.5.8; 13 §13.3.4, §13.5–§13.6).

**Relay**

26. MUST refuse a ticket bundle that names another relay, and refuse and drop nodes of tranches
    outside a non-empty `serves` (v0.5.8; 07 §5.3, 08 §7). The legacy `tickets` bundle is still
    sent and accepted, which leaves the per-relay restriction open to a node that uses it.
27. In a `bind-check` session MUST deliver over UDP only to an address confirmed by nonce echo
    (v0.5.8; 07 §6.5). Sessions without the capability keep the unchecked binding unless
    `RELAY_REQUIRE_BIND_CHECK=true` (off by default).
28. MUST refuse to enroll without a coordinator fingerprint; MUST use new connections to the
    coordinator after renewing (v0.5.7; 08 §2.1, §4.6).

**Mixed deployments.** Upgrade the coordinator first: a v0.5.8 or later client needs
`mesh_ranges` (sent from v0.5.7) and TLS 1.3. A v0.5.10 coordinator serves v0.5.0 – v0.5.9
clients and relays in their own forms (they send no capabilities). Store rollback: a coordinator
of v0.5.7 or earlier cannot open a store that a v0.5.8 or later coordinator has served, nor read
its backups; rolling back means restoring a backup taken before the upgrade (13 §13.3.4, §13.5).

## 5. Interop hazards worth knowing first

These are collected from the chapters; each is detailed where cited. Numbers 1 – 18 are those of
the v0.5.0 contract.

1. **Upgrade the coordinator first** (extended). v0.3.x and later clients and relays can't
   complete TLS with a v0.2.x coordinator; a v0.5.7 or later client or relay also refuses to
   enroll where no fingerprint is sent; a v0.5.8 or later client gets **no address and no peers**
   from a coordinator that sends no usable `mesh_ranges` (any before v0.5.7, or a `mesh_cidr`
   that is not private or is wider than /8), and needs TLS 1.3 (01 §5, 03 §2.1, 04 §11, 08 §4.6).
2. **`relayproto` v1 and v2 don't interoperate, silently** (unchanged; from v0.5.7 a silent relay
   is passed over after three rounds when another is usable) (07 §13).
3. **PQ needs clocks within 2 minutes between every pair** (changed: InitAuth is unconditional
   from v0.5.8), and so does Punch2. **Nodes before v0.3.0 get no PQ PSK from v0.5.8 or later
   nodes, so no tunnel** (v0.1.x since v0.5.5) (06 §7.2, §10; 07 §10.1).
4. **Coordinator clock stepping back** (unchanged) (04 §10, 03 §5.6).
5. **Byte-exact JSON for signatures** (unchanged; the report digest of 03 §5.1.2 is over Go's
   re-encoding too, but a mismatch there only costs a full report) (02 §3, 00 §7).
6. **Leases on an idle mesh** (fixed in v0.5.7): the coordinator re-sends a map at half lease.
   The hazard remains against coordinators up to v0.5.6 (03 §5.4, §6).
7. **Mesh IPv6 is not in use** (unchanged) (04 §13, 05 §5.2).
8. **Expired node certificates** (changed in v0.5.8): a node's current or previous certificate
   renews for 30 days after it expired. Against a coordinator up to v0.5.7, and after 30 days,
   the node must re-enroll (01 §5, 03 §7).
9. **Relays lose the coordinator after their first certificate renewal** (fixed in v0.5.7 on the
   relay). A v0.5.0 – v0.5.6 relay still does (08 §4.6).
10. **Deleted nodes' certificates** stay revoked until they expire (unchanged since v0.4.0); from
    v0.5.8 so do the superseded certificates of inactive nodes (01 §7).
11. **A plain renewal doesn't revoke the superseded certificate** (unchanged for active nodes); a
    rename, transfer or demotion retires all of them at once (03 §7).
12. **Plain-login SSH certificates** (resolved in v0.5.7): none are issued. The reverse is new:
    pre-v0.3.0 managed sshds and system sshds with an unbound `setup-host` drop-in refuse every
    mesh SSH login until updated or set up again (09 §3.1.1, §8).
13. **Group members lose commands** (unchanged; from v0.5.8 they also don't see a pending
    enrollment's code) (12 §12.2.1, §12.2.4).
14. **Docker-published host ports** (unchanged) (04 §13, 05 §9).
15. **Invalid search domains** (unchanged since v0.4.0) (04 §14.2).
16. **Fixed since v0.2.1** (unchanged) (07 §10).
17. **Updating from v0.4.1 or earlier outside systemd** (unchanged). In general it is the old
    client that performs an update, so the fixes of 10 §6 apply from the next update on.
18. **All DNS goes through the stub by default** (unchanged) (04 §14.3).
19. **TLS 1.3 only** (v0.5.8): a TLS 1.2-only client, relay or zeropoint can't reach a v0.5.8 or
    later coordinator, and a v0.5.8 or later client can't reach a TLS 1.2-only coordinator
    (01 §5.1).
20. **"v0.5.8 or later" means exactly `vX.Y.Z`** in a peer's `client_version`: `dev` and
    `vX.Y.Z-N-g…` builds get the old forms (three PQ fragments, old Punch). A third-party client
    MUST NOT report a release version of v0.5.8 or later unless it accepts two-fragment PQ
    messages and speaks Punch2 (00 §9; 06 §6.1; 07 §10.1).
21. **Digest versions use the full uint64 range** and are not ordered: JSON readers that go
    through doubles corrupt them (08 §4.3; 11 §2.1).
22. **A client that sends no session token** (before v0.5.8, or third-party) can, after its own
    restart, be without a tunnel to peers it cannot reach itself until their next PSK rotation
    (about 2 minutes); with `-withhold-from-old-clients` set, for longer (04 §5.2; 05 §7.4).
23. **Relays**: a v0.5.8 or later relay fails TLS without its name as SNI; with `serves` set it
    refuses other tranches; with `RELAY_REQUIRE_BIND_CHECK` it serves clients without
    `bind-check` on the stream only (07 §5.1, §6.5; 08 §7).
24. **Connection caps**: more than 64 nodes or browsers behind one address (256 per IPv4 /24)
    need `-max-conns-per-client` raised (03 §2.1; 13 §13.8).
25. **MTU** differs across versions (1280 from v0.5.8, 1420 before) and is not negotiated
    (05 §2.1).
26. **Open pages and scripts**: an SSH approval page from before v0.5.8 fails with "this page is
    out of date"; scripts that posted `{id}` to `/api/ssh/approve` must use the begin/finish pair;
    the `ssh-cert` refusal text changed (09 §4.1, §4.2.1).
27. **Store and backups are not readable by v0.5.7 or earlier** once v0.5.8 or later has served
    (13 §13.3.4, §13.5).

## 6. Scope limits

- v0.1.x and v0.2.x client and coordinator internals are not specified; only v0.5.10's behavior
  toward them.
- `zeropoint` itself is described only as far as client and coordinator must serve it, plus the
  behavior changes that affect them.
- The web UI's HTML/CSS and the styled terminal output are informative; the web routes, cookies
  and WebAuthn ceremonies are normative (02 §8).
- Statements about what v0.5.0 – v0.5.9 components do come from the earlier contract, the
  upstream history and the v0.5.10 code; no older binary was run for this contract. The v0.5.6
  attribution is inferred (§1).
