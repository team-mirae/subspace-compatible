<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.11 — interface contract

This directory specifies every externally observable interface of subspace **v0.5.11**: wire
formats, HTTP APIs, cryptographic protocols, certificate profiles, timers, local interfaces and
the behavior each component must exhibit so that an independently built client, coordinator or
relay interoperates with the real v0.5.11 implementations of the other two.

v0.5.11 is the release after [v0.5.10](../v0.5.10/README.md) (one merge, PR #37). §4 lists every
change since v0.5.10, and §4.1 collects the ones a compatible implementation has to act on for
security; changes from v0.5.0 to v0.5.10 are in the v0.5.10 README §4. No frame or byte layout
changed: the `pqpsk` and `relayproto` vectors are those of v0.5.10. The wire additions are
optional JSON fields (`Peer.caps`, `RelaySyncResponse.previous_ticket_keys`,
`SSHCertRequest`/`SSHCertResponse.window_token`, `GateConfig.callback_origin`, manifest `expires`
and `sequence`). Most of the release tightens what the coordinator accepts and how it holds up
under load, and what the client believes from peers, relays and resolvers.

**Release status:** tagged `v0.5.11` on 2026-12-05 (19:48 UTC); client release signed (manifest
`created` 2026-12-05T19:58:19Z, `expires` 2027-06-03T19:58:19Z, `sequence` 1796500699; both
signatures verified for this contract, see [10](10-release-and-update.md) and
[`vectors/release/`](vectors/release/)). The coordinator offered this release to clients on
2026-12-06 (`subspace update -check` on a mesh node: `v0.5.9 -> v0.5.11`). Which version the
deployed coordinator and relays themselves run was not checked for this contract.

## 1. Release identity

| Item | Value |
|---|---|
| Version string | `v0.5.11` (linked into `core.Version`) |
| Upstream commit | `133602a` ("Merge pull request #37 from team-mirae/security-fixes-5"), on top of v0.5.10 `c1d59c4` |
| Released | 2026-12-05: tag `v0.5.11`; signed client manifest (Ed25519 + ML-DSA-65, `created` 19:58:19Z), see [10](10-release-and-update.md) |
| Toolchain | Go 1.27 (rebuilt for this contract with Go 1.27.4), `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.11"`, in an emptied environment (`GOFLAGS=`, `GOENV=off`, `GOWORK=off`, `GOTOOLCHAIN=local`) as `scripts/release.sh` now does |
| Git tag | `v0.5.11` (upstream also tags `v0.5.8`, `v0.5.9` and `v0.5.10`) |

Reproducibility was verified: building commit `133602a` (from `git archive v0.5.11`) with the
flags above gives the three `subspace` binaries byte-identical to the signed manifest's hashes
(all three match; none differs). `hyperspace`, `relay` and `zeropoint` are not in any manifest;
their hashes below are this contract's build, for reference.

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `84ba5d83f4783d43b26d8d57a8e9a8bc3d646bd0b58b92cff44713cdf66204fc` (= manifest) |
| `subspace` | linux/amd64 | `a4927c8eb8b2935c4faea0fef1646c32761bb30feb52c56747ef4c0d4da3ddd4` (= manifest) |
| `subspace` | linux/arm64 | `9dc6e22e38fc67b3c9a44712cee62f2f69b0b9bdb09e792f80b762e1716afbcd` (= manifest) |
| `hyperspace` | linux/amd64 | `d6fdc93f243e37924e167863c920750cad9a4194ad287e7081dfa1922ce7cc66` |
| `hyperspace` | linux/arm64 | `3609fe5af82e84d2f855392e2b2030b81d31db688b1024b8f4886d1c8fa02151` |
| `relay` | linux/amd64 | `e5b5c1cb2c08ae96c6ea31ddcb1fa9f38dd58bd72a27921e2f34ac65cc987d29` |
| `relay` | linux/arm64 | `c93579bfe2feff2187ff2280a1c100fa3d30908214ef7e23c73af2e779a151b2` |
| `zeropoint` | linux/amd64 | `e374ad787a7fb415255c1f882280b4f4a7d3bdf055024990248c121849bc637d` |
| `zeropoint` | linux/arm64 | `370a18fd0f4bf0e8e59c849be69372149ab96a552dd5113940e70deb84a17486` |

Only the `subspace` binaries are in the signed update manifest; `hyperspace`, `relay` and
`zeropoint` are deployed by hand. A manifest may also list clients built elsewhere from this
contract (10 §7.3).

## 2. Documents

| # | Document | Contents |
|---|---|---|
| 00 | [Overview](00-overview.md) | Architecture, trust model, key inventory, naming and reserved names, identifiers, wire encoding conventions, HTTP conventions (connection pools, generic errors), capabilities, peer caps and version gates |
| 01 | [PKI](01-pki.md) | CA hierarchy, every certificate profile (incl. the coordinator mesh TLS certificate), every TLS connection, node certificate standing, coordinator fingerprint, revocation, non-X.509 signing keys (incl. the rotatable relay ticket key), key sealing |
| 02 | [Enrollment and web](02-enrollment-and-web.md) | Device-code enrollment (typed code, fingerprint, replay and pending caps, key checks), WebAuthn relying party, bound ceremonies, sessions, registration links, rate limits, listener limits, full web HTTP surface |
| 03 | [Node API](03-node-api.md) | Every node-facing `/api/v1` endpoint, connection pools, SNI and mesh-only mode, per-node rate limits, sync long-poll, sync capabilities, what reports are kept, renewal, service certificates, client sync loop |
| 04 | [Network map and policy](04-netmap-and-policy.md) | How the coordinator builds each node's map (incl. `caps`, search-domain order, `serves`); how the client applies it: map ordering, mesh ranges, reply-only peers, session tokens, shared mesh addresses, packet filter, mesh DNS and overrides |
| 05 | [Datapath](05-datapath.md) | WireGuard conformance, userspace handshake budgets, interface, ports, peers, roaming, PSK installation, restarted peers, kernel vs userspace, the kernel forwarder's attribution checks, the mesh-address guard, sleep and network changes |
| 06 | [PQ PSK exchange](06-pq-psk.md) | ML-KEM-768 PSK exchange (v2 with authenticated Init), byte layouts, key schedule, "SQ" UDP framing in two sizes, engine timers and budgets (incl. Resp2 check budgets and reassembly pools), test vectors |
| 07 | [Relay protocol](07-relay-protocol.md) | `relayproto` v2 frames and MACs, confirmed bindings, tagged punch probes, node↔relay TLS and UDP, replay windows, tickets (bundle age, previous keys), caps, per-owner share and limits, client path selection |
| 08 | [Relay ↔ coordinator](08-relay-coordinator.md) | Relay tranche, relay enrollment, `/api/v1/relay/sync` (one poll per relay), ticket key and its rotation, per-relay ticket bundles, served tranches and scoped denylist, relay state and CLI |
| 09 | [SSH](09-ssh.md) | SSH CAs, target- and source-bound user certificates, forwarding policy, host certificates, touch approval bound to the request, the token-bound touch window, managed sshd, `subspace ssh` |
| 10 | [Release and update](10-release-and-update.md) | Signed manifest with expiry and sequence, compiled-in release keys, version ordering, freshness, update endpoints and flow, downgrade refusal, externally built clients |
| 11 | [zeropoint](11-zeropoint.md) | Gate config and its long-poll (`callback_origin`), gate-only socket, assertions, `/zp/authorize`, the bound sign-in callback, the daemon `gate` call |
| 12 | [Local interfaces](12-local-interfaces.md) | CLIs of all three binaries, daemon control socket with its authorization and bounds, `Status`, `ReleaseInfo.warnings`, state files, service units |
| 13 | [Coordinator internals](13-coordinator-internals.md) | Data model, store and journal, `init`, migrations, admin commands, KEK, host-file checks, backups and restore, ACME, background jobs, IP allocation |
| — | [vectors/pqpsk](vectors/pqpsk/) | Deterministic PQ PSK test-vector generator (v2, InitAuth, both fragment sizes) and expected output |
| — | [vectors/relayproto](vectors/relayproto/) | Independent builder for every `relayproto` v2 frame (incl. BindCheck, BindAck, Punch2), the punch key and tags, checked against upstream |
| — | [vectors/release](vectors/release/) | The real signed v0.5.11 manifest (with `expires` and `sequence`) and both signatures |

**Vectors.**

- `pqpsk` and `relayproto`: unchanged from v0.5.10. Both generators, run against `133602a`
  (`go run .` in the vector directory, with `go.mod`'s `replace` pointing at an upstream
  checkout), print their `expected-output.txt` byte for byte; only the `go.mod` comments name the
  new commit.
- `release`: the signed v0.5.11 manifest from the upstream release directory. With upstream
  `release.Verify` (at `133602a`, production keys) both signatures verify and the manifest parses
  with `expires` − `created` = 180 days; each of the 31 280 single-bit flips of the manifest or of
  either signature is rejected. `Freshness` at the time of writing gives no warning, and warns
  when given a remembered sequence one higher.

## 3. What to read to build one component

All three: **00, 01** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps) |
| **Coordinator** (`hyperspace`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (which peers get an exchange) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real v0.5.11 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`) differ from what v0.5.11 does; this contract follows
the code. Mixed-version behavior is in each chapter's interop notes and in 00 §9, 03 §9, 06 §10,
07 §13.1, 08 §10, 09 §8, 11 §9 and 12 §12.2.7.


## 4. Changes since v0.5.10

All in v0.5.11 (PR #37). "Where" names the chapter section that specifies the change. Rows
marked † are security-relevant and summarized for implementers in §4.1.

### Coordinator: transport, enrollment, web

| Component | Change | Where |
|---|---|---|
| Coordinator † | Three connection pools per listener instead of one. **Node**: connections whose TLS handshake showed a client certificate that verifies (`-max-conns` 1024, `-max-conns-per-client` 64; never displaced). **Anonymous**: `-max-anon-conns` 1024, `-max-anon-conns-per-client` 8; closed after 15 s idle, at the first idle moment after 60 s, and at 5 min. **Pending** (handshake not done): 256, 8 per client, 15 s. A client is an IPv4 address or IPv6 /64; a /56 gets twice, a /48 or IPv4 /24 four times the per-client figure (so 32 anonymous per /24). A full pool displaces a connection instead of refusing. The port-80 listener uses the same pools. Clients must retry on a new connection | 00 §8.1; 01 §5.1; 02 §3.1, §8.5; 03 §2.1, §9; 13 §13.8; 12 §12.3.3 |
| Coordinator † | `enroll/start` rate limit is tiered: per address or /64 a new client starts with 3 tokens, refills one per 20 s, bursts to 10; a /56 gets twice, a /48 or IPv4 /24 four times that | 02 §3.6; 03 §3.1 |
| Coordinator † | Pending enrollment caps: 10 waiting per address or /64, 40 per /48 or IPv4 /24, 1000 in all. At a cap the oldest waiting request is dropped if it is at least 2 minutes old; otherwise 503 with `Retry-After: 30`. Requests being approved or approved are never dropped | 02 §3.5, §3.8; 00 §8.4; 13 §13.9 |
| Coordinator † | A repeated `enroll/start` (same identity key and the same signature `r`) gets 409, also after the earlier request was approved or collected; a new signature by the same key replaces that key's waiting request | 02 §3.4 rule 9, §3.8 |
| Coordinator † | The ML-KEM key must parse as an ML-KEM-768 encapsulation key; separate error texts for the WireGuard and the ML-KEM key | 02 §2, §3.2, §3.4 |
| Coordinator † | At approval, a WireGuard or ML-KEM key that any node already holds is refused | 02 §2, §5.3 rule 4a, §5.5 |
| Coordinator † | Reserved names for new node names: `wpad`, `isatap`, `autodiscover`, `autoconfig`, `local`, `localdomain`, `broadcasthost` and `ip6-localhost`, `ip6-loopback`, `ip6-localnet`, `ip6-allnodes`, `ip6-allrouters` (`localhost` was already reserved). A node can't take a tranche's name and a new tranche can't take a node's. Existing nodes keep their names | 00 §5.2; 02 §3.4, §5.3; 13 §13.2.1, §13.2.7, §13.2.8 |
| Coordinator | Approval is idempotent: the same user approving again gets 200 and the same node. While an approval commits the poll answers 202; a poll that collects keeps the entry, marked collected | 02 §4, §5.2 |
| Coordinator † | Generic error texts: store and CA failures on `sync`, `enroll/poll`, `service-cert` and device approval read "the coordinator could not complete this request; try again later" (details logged) | 00 §8.4; 02 §5.2–§5.3; 03 §5.4, §8 |
| Coordinator (web) † | WebAuthn clone detection compares with the counter stored when the challenge was issued; an assertion from the same key that finishes out of order is refused without flagging the key | 02 §6.6 |
| Coordinator (web) | `/zp/authorize` is served with `Referrer-Policy: origin`; `/healthz` logs only changes | 02 §8.1–§8.2; 11 §4 |

### Coordinator: node reports and maps

| Component | Change | Where |
|---|---|---|
| Coordinator † | Reported endpoints, IPv6 mappings and observations are unmapped and then filtered: 0.0.0.0/8, 100.64.0.0/10, 192.0.0.0/24, 198.18.0.0/15, 240.0.0.0/4, 100::/64, 2001:2::/48, the relay path prefix `fd73:7562:7370::/48`, link- and interface-local multicast, and port 0 are dropped (private ranges are kept) | 03 §5.3; 04 §6.1 |
| Coordinator † | An IPv6 mapping counts as a candidate only within the /64 of the sync address or of a reported endpoint | 03 §5.3; 04 §6.3 |
| Coordinator | `pq_port` is kept only if it is `wg_port`+1, or ≥ 1024 and ≠ `wg_port`; `ssh_port` only if it is 22 or ≥ 1024; otherwise 0 | 03 §5.1, §5.3; 04 §6.1 |
| Coordinator † | A new `instance` or `client_version` is paced per node (5, then one per 5 min); past that, maps keep the old values. One owner's nodes share a change budget (100, then one per 2 s) | 03 §3.1, §5.3; 04 §5.4, §6.1; 13 §13.9 |
| Coordinator | Wakes of waiting syncs are gathered into one per 500 ms | 03 §5.3; 13 §13.9 |
| Coordinator | `ssh_host_legacy` is ignored (not kept) | 03 §5.1, §5.3; 09 §3.1.1, §5.1 |
| Coordinator | `search_domains` order: own tranche first, then by level and name, mesh domain last | 04 §5, §8.1, §9 |
| Coordinator † | A node's map lists in each relay's `serves` only the tranches that node sees: its own and those of its full peer entries | 04 §7.1, §8.4; 08 §6.2 |
| Coordinator | The relay ticket key is part of the map digest: a key rotation sends every node a new map | 03 §5.4; 04 §7.2; 08 §6.2 |
| Coordinator, Client | New `Peer.caps` (`punch2`, `pq-large-fragments`). The coordinator gives both to bare reply-only entries, to every peer under `-withhold-from-old-clients`, and to a live peer with a session token that reports a release ≥ v0.5.8. A client that sees caps on any peer in its map chooses Punch2 and the two-fragment PQ form by caps for every peer; otherwise by `client_version` as before | 00 §9; 04 §5.5, §8.3, §8.5, §12.2; 06 §6.1, §7.2, §10; 07 §10.1, §13.1 |

### Relays and the relay ticket key

| Component | Change | Where |
|---|---|---|
| Coordinator | `hyperspace relay rotate-ticket-key [--overlap D]` (0 – 24 h, default 24 h): the newest key signs, the one before it is accepted until the overlap ends | 08 §3.3, §5; 01 §4, §8.2; 00 §4; 13 §13.2.13, §13.6.10 |
| Coordinator, Relay † | `RelaySyncResponse.previous_ticket_keys` (omitempty; in the version digest only when non-empty). Relays accept bundles under the current or a listed previous key and drop registrations made under a key no longer listed | 08 §4.3–§4.4, §5, §7; 07 §5.3, §5.5 |
| Coordinator † | The denylist and revoked serials sent to a relay are scoped to the tranches it serves; tombstones record `tranche_id` (older rows still go to every relay) | 08 §6.1; 01 §7; 13 §13.2.18 |
| Coordinator | One waiting relay sync per relay: the replaced poll gets 429 `replaced by a newer sync from this relay`, `Retry-After: 1`; relay configurations are cached per view | 08 §4.2, §4.4 |
| Relay † | A bundle older than the newest unexpired one registered for the same key is refused: "tickets are older than ones already registered; use the newest" | 07 §5.2, §5.3 check 9; 08 §7 |
| Relay † | `RELAY_REFUSE_ANY_RELAY_TICKETS` (default false) refuses bundles that name no relay: "tickets name no relay; update the client" | 07 §5.3 check 3b; 08 §7, §9; 12 §12.4.2 |
| Relay † | Data gets `Status(Denied)` when the destination's registered bundle is newer than the sender's and does not list the sender | 07 §7, §8.2 |
| Relay † | UDP frames are charged to their session first (20 000/s for frames that pass the MAC, 50/s burst 100 for MAC failures); the per-source budget applies only to frames naming no live session, failing the MAC, or arriving while the session's failures are over pace. Echo from a bound address no longer draws on its source's budget | 07 §2, §6.3, §8.1, §8.4 |
| Relay | The daily share (`RELAY_NODE_SHARE`) is counted per owner (`owner=` in the node certificate), not per node | 07 §2, §5.5, §7, §9; 08 §9 |
| Relay | A stored cap day more than one day ahead of the clock moves to the clock's day, keeping the bytes counted; NaN and infinite cap and share values are refused; the unit starts after `time-sync.target`; `config.json` keeps `previous_ticket_keys` | 07 §9; 08 §9; 12 §12.4.2, §12.5.2, §12.6.4–§12.6.5 |

### Client: datapath, PQ, DNS, filter

| Component | Change | Where |
|---|---|---|
| Client † | Userspace device: handshake messages are handled off the data path (queue 1024, dropped when full). Under load (more than 64 initiations with valid mac1 per second) initiations are budgeted per source (IPv4 address, IPv6 /64 or relay address: 5, then 20/s) and overall (100, then 1000/s). An initiation repeated byte for byte from the same address and port is always dropped before the DH (last 4096 remembered) | 05 §2.4 |
| Client † | Endpoint candidates in `fd73:7562:7370::/48`, in 0.0.0.0/8 and 255.255.255.255 are never used (also by the relay path selector) | 04 §12.4; 05 §5.5; 07 §11.1 |
| Client † | The kernel forwarder passes a relayed datagram only as its sender's: an initiation must decrypt to the named peer's static key (10, then 5/s per peer); a response, cookie reply or transport message must carry a receiver index the kernel sent to that peer through the forwarder (last 48) | 05 §4.2; 07 §11.6 |
| Client † | A relayed PQ message that the relay attributes to another peer's virtual address does not move a peer's relay address | 06 §7.8, §8 |
| Client † | PQ receiver budgets: Resp2 checks per peer from a known address 8, then 2/s; from other addresses 4, then 1/s, and also a per-source (4/s, burst 8) and an overall (32/s, burst 64) budget. Reassembly in two pools (256 for sources a peer is known at, 128 for others; per-source cap 8). Directly received InitAuth and Resp2 wait for a per-peer worker lane, at most 2 per peer; InitConf and Ack are found by a session-id index | 06 §6.2, §7.1, §7.4–§7.5 |
| Client † | Peers that share a mesh address, with each other or with this node, are all left out (logged and shown as a map error) | 04 §11, §12.1; 05 §5.1 |
| Client † | Userspace filter: a peer-opened TCP flow has a 60 s lifetime ("opening") until the remote side sends a non-SYN packet after the answer; such a flow is saved as not established across a restart | 04 §13.2 |
| Client † | Kernel datapath: the nftables table is checked every 3 s and on every status read and put back after a flush; a failure shows as `guard_error` | 04 §13.3; 05 §9 |
| Client † | DNS stub: a forwarded answer that names a mesh or overridden name (owner, CNAME or DNAME target), or can't be parsed, becomes SERVFAIL; a label containing `.` is malformed; service names resolve only under `<node>.<tranche>.<mesh>` whose first label is not a tranche; a first label `wpad` or `isatap` gets NXDOMAIN | 04 §14.1 |
| Client | Search domains are installed with the own tranche first | 04 §14.2 |
| Client † | The `resolv.conf` link is resolved once; further links are followed only in root-only directories, at most 8 hops, to a regular file of at most 1 MiB | 04 §14.2 |

### SSH

| Component | Change | Where |
|---|---|---|
| Coordinator, Client † | `window_token` in `SSHCertRequest` and `SSHCertResponse`: a touch window is usable only with the token handed to the caller that touched. The window ends 10 minutes after the touch and does not slide (the 1 h maximum is gone); at most 16 per source node | 09 §4.1, §4.2, §4.2.2 |
| Client † | The daemon keeps window tokens per local uid, target (as typed) and principal, in memory only, 10 minutes, at most 64, cleared on logout; never returned on the socket, and a token sent by a socket caller is ignored | 09 §6.2; 12 §12.2.3–§12.2.4 |
| Coordinator | The key ID gains ` cred=<id>` and, for a windowed certificate, ` window=1`; a windowed certificate's audit actor is the node, and the node's last-credential fields are not updated for it | 09 §3.1, §4.2.2, §4.4 |
| Coordinator † | The approving key is checked again when an approved request is redeemed and when a window is used (key active and unflagged, owner active, classical cutoff not passed): otherwise 403 "the key that approved this login may no longer approve it; ask again" | 09 §4.1, §4.2 |
| Client † | `subspace ssh` passes `ForwardAgent=no`, `ForwardX11=no`, `ForwardX11Trusted=no`, `ClearAllForwardings=yes`, `GSSAPIDelegateCredentials=no`, `Tunnel=no` and `ControlPath=none`, each unless its own command line sets it; bundled short options are parsed like getopt | 09 §6.1–§6.2; 12 §12.1.9 |
| Client | The managed sshd falls back to port 822 when its high ports are taken (but see §5 hazard 30: the coordinator does not publish it) | 09 §5.1–§5.2; 12 §12.2.5 |
| Client † | `ssh setup-host` checks `Match` blocks from one peer address per tranche (at most 4) and up to 128 users; it warns about accounts it couldn't check and about nsswitch passwd sources other than files | 09 §5.6; 12 §12.1.9 |

### Release, host commands, zeropoint

| Component | Change | Where |
|---|---|---|
| Client, Publishing † | Manifests carry signed `expires` (`created` + 180 days) and `sequence` (`created` in Unix seconds). `Verify` rejects an `expires` not after `created`. The client keeps the highest sequence offered (`<state>/release-sequence`) and warns (`ReleaseInfo.warnings`, shown by `update` and `doctor`) on an expired or lower-sequence manifest; a manifest without the fields is accepted with a warning until 2027-06-01T00:00Z and refused from then on | 10 §1.1–§1.2, §3, §3.2, §6; 12 §12.1.8, §12.1.10, §12.2.6, §12.5.1 |
| Coordinator | `release publish` reads the source through `os.Root`, publishes the bytes it verified, builds in a temporary directory and refuses a version that isn't a release version | 10 §5.2; 13 §13.6.9 |
| Publishing | Build and release tool in an emptied Go environment; a dirty `go.sum` or a `go.work` refuses publishing; MFA code handling and `release-mfa.sh --replace` | 10 §7.1, §7.3 |
| Client CLI † | `logout` and `uninstall`, run as root, remove `setup-host`'s sshd drop-in with its CA and certificate files (then reload sshd) and the trusted mesh root; `trust install` records the root it installed | 09 §5.6; 12 §12.1.4, §12.1.7, §12.1.11, §12.5.1 |
| Client CLI † | `cert issue --out` refuses a directory owned by another non-root user | 12 §12.1.6 |
| Coordinator † | `serve` and server-less host commands check every parent directory of `.env` and the KEK and the `backup-upload` hook; a server-less host command run as root drops to the store owner; `install` writes through synced temporary files; the backup unit is sandboxed | 12 §12.3.3, §12.3.5–§12.3.6, §12.6.3; 13 §13.5–§13.6 |
| Coordinator, zeropoint † | `GateConfig.callback_origin`: zeropoint checks `Origin` on the sign-in callback (403 "sign-in must come from the coordinator's page"); without the field it accepts `null`, no `Origin`, or the sign-in URL's origin | 11 §2.1, §4, §5.4, §9 |
| zeropoint † | The state cookie is bound by HMAC to host and state; 421 `misdirected request` when SNI is present and differs from `Host`; connection caps (4096 per listener, 64 per IP or /64, 256 per /24 or /48, before TLS, with idle eviction; `--max-conns*`); about 23 proxy identity headers and 16 header-name prefixes are stripped | 11 §4, §5.4, §7 |

### 4.1 Security-relevant changes

What an implementation built from the v0.5.10 contract has to pick up. Each item names the
component bound; the cited section has the exact rule. Where an older party leaves a hole open,
the item says so.

**Client** (including clients built elsewhere from this contract)

1. MUST retry a coordinator request on a new connection when the connection is closed on arrival
   or between requests, and SHOULD present the node certificate on every connection so that it
   counts toward the node pool; an enrolling client is anonymous and gets at most 5 minutes per
   connection (00 §8.1; 02 §3.1, §8.5; 03 §2.1).
2. Enrollment: MUST generate fresh WireGuard and ML-KEM-768 keys for each enrollment, MUST sign
   each `enroll/start` anew (a byte-identical repeat gets 409), and MUST handle 503 with
   `Retry-After`; MUST NOT pick a reserved name or a tranche's name (02 §2, §3.4–§3.5, §3.8).
3. MUST leave out every peer whose mesh address is held by another peer or by itself (04 §11,
   §12.1).
4. MUST NOT use an endpoint candidate in `fd73:7562:7370::/48`; SHOULD drop 0.0.0.0/8 and
   255.255.255.255 too (04 §12.4; 05 §5.5).
5. With kernel WireGuard behind a relay forwarder, MUST pass a relayed datagram only when it is
   attributable to the named peer (05 §4.2; 07 §11.6). MUST NOT move a peer's PQ relay path on a
   message the relay attributes to another peer (06 §7.8).
6. MUST accept two-fragment PQ messages and speak Punch2 whenever a v0.5.11 coordinator may give
   it caps: when it reports a release ≥ v0.5.8 with a session token, when it is a bare entry, and
   always under `-withhold-from-old-clients`. SHOULD choose forms by `Peer.caps` when any peer in
   the map carries them (00 §9; 04 §5.5; 06 §6.1; 07 §10.1).
7. DNS stub: MUST return SERVFAIL rather than pass on a forwarded answer that names a mesh or
   override name; MUST treat a label containing `.` as malformed; MUST NOT answer `wpad` or
   `isatap` from the mesh; MUST resolve service names only under a node-shaped name whose first
   label isn't a tranche (04 §14.1).
8. Releases: MUST refuse a manifest without `expires` and `sequence` from 2027-06-01T00:00Z,
   MUST reject an `expires` not after `created`; SHOULD keep the highest sequence across restarts
   and warn on a lower or expired manifest (10 §3, §3.2).
9. SSH: if it keeps touch-window tokens, MUST keep each for the local user it was issued to and
   never hand it to another socket caller; MUST handle 403 on a redeemed approval by asking again
   (09 §4.1, §4.2.2, §6.2; 12 §12.2.4). A client that keeps no token stays correct and touches
   for every certificate. SHOULD default `subspace ssh` to no forwarding (09 §6.1).
10. Relays: MUST register the newest ticket bundle (the per-relay one where the map has it) and
    never go back to an older one; MUST re-register when a relay drops a registration after a
    key rotation (07 §5.3; 08 §7).
11. SHOULD (hardening, not interop): budget handshake initiations per source and drop repeated
    ones (05 §2.4); budget PQ Resp2 checks and split reassembly pools (06 §6.2, §7.4); give
    half-open peer-opened TCP flows 60 s (04 §13.2); restore the kernel filter after a flush
    (04 §13.3); remove the trusted root and `setup-host` configuration on logout (12 §12.1.4);
    refuse a `cert issue` directory owned by another user (12 §12.1.6); resolve `resolv.conf`'s
    link once (04 §14.2).

**Coordinator**

12. MUST filter reported endpoints, mappings and observations (special-purpose ranges,
    100.64/10, the relay path prefix, port 0) and take an IPv6 mapping only within a /64 of the
    sync address or a reported endpoint (03 §5.3; 04 §6.1, §6.3).
13. MUST pace changes of `instance` and `client_version` and hold the old values when over
    budget; MUST keep an owner-wide change budget (03 §3.1, §5.3).
14. MUST list in a node's map only the `serves` tranches that node sees (04 §7.1; 08 §6.2), and
    scope a relay's denylist and revoked serials to the tranches it serves (08 §6.1).
15. Enrollment: tiered start limits, pending caps, 409 on a replayed signature, ML-KEM-768
    parsing, key uniqueness at approval, reserved names (02 §3.4–§3.6, §5.3).
16. SSH: a touch window MUST be bound to a token handed only to the touching caller, MUST end 10
    minutes after the touch without sliding, and the approving key MUST be checked again at
    redemption and at each use of the window (09 §4.1, §4.2.2).
17. MUST keep anonymous connections from crowding out nodes (separate pools, idle and age
    limits) (03 §2.1; 13 §13.8). MUST answer store and CA failures with a generic text (00 §8.4).
18. WebAuthn: MUST NOT flag a key for an out-of-order assertion it can attribute to a race, and
    MUST still refuse it (02 §6.6).
19. Gate: SHOULD send `callback_origin` (11 §2.1). Host: MUST refuse a `.env`, KEK or hook whose
    parent directories others can change (13 §13.5).

**Relay**

20. MUST accept bundles under the current and the listed previous ticket keys only, and drop
    registrations made under a key that leaves the list (07 §5.3, §5.5; 08 §7).
21. MUST refuse a bundle older than the newest unexpired one registered for the key, and answer
    `Status(Denied)` when the destination's newer bundle omits the sender (07 §5.3, §8.2).
    `RELAY_REFUSE_ANY_RELAY_TICKETS` closes the legacy any-relay bundle; it is off by default, so
    the v0.5.10 hole (a node using the legacy bundle at a relay it wasn't issued for) stays open
    until an operator sets it.
22. MUST charge UDP frames to their session before the per-source budget (07 §8.4).

**zeropoint**

23. MUST check the sign-in callback's `Origin` and the HMAC-bound state cookie, answer 421 on a
    Host/SNI mismatch, cap connections before TLS, and strip proxy identity headers (11 §5.4, §7).

**Mixed deployments.** Upgrade the coordinator first, as before; a v0.5.11 coordinator serves
v0.5.0 – v0.5.10 clients and relays in their own forms. Older clients ignore `caps`,
`window_token` and the manifest's new fields; older relays ignore `previous_ticket_keys`; older
zeropoints ignore `callback_origin`. What changes for them: an older client that holds an
anonymous connection longer than 5 minutes (only enrollment does) is cut and must retry; a
v0.5.9 – v0.5.10 `subspace ssh` gets a touch for every certificate from a v0.5.11 coordinator,
because it never sends a `window_token`; an older relay refuses bundles under a rotated-out key
at once (no overlap); and since denylists are now scoped to served tranches, a relay before
v0.5.8, which doesn't enforce `serves`, can be left without the keys of tranches it is not
configured to serve (08 §4.3). Store: v0.5.11 adds one optional field (`tombstone.tranche_id`), and
`rotate-ticket-key` stores a second ticket key; a v0.5.10 coordinator opening a store that has
two ticket keys takes whichever it reads last (not checked which), so roll back only from a
backup taken before a rotation, or don't rotate until the upgrade is settled (§5 hazard 35).

## 5. Interop hazards worth knowing first

These are collected from the chapters; each is detailed where cited. Numbers 1 – 27 are those of
the v0.5.10 contract; 28 onwards are new in v0.5.11.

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
20. **"v0.5.8 or later" means exactly `vX.Y.Z`** in a peer's `client_version` (changed: from
    v0.5.11 the map's `caps` decide when any peer carries them). The coordinator gives caps only
    to a live peer with a session token that reports a release ≥ v0.5.8, to bare entries, and to
    every peer under `-withhold-from-old-clients`; so `dev` and `vX.Y.Z-N-g…` builds still get
    the old forms (three PQ fragments, old Punch) unless they are bare or the flag is set. A
    third-party client MUST NOT report a release version of v0.5.8 or later, and MUST NOT run
    where the flag is set, unless it accepts two-fragment PQ messages and speaks Punch2 (00 §9;
    04 §5.5; 06 §6.1; 07 §10.1).
21. **Digest versions use the full uint64 range** and are not ordered: JSON readers that go
    through doubles corrupt them (08 §4.3; 11 §2.1).
22. **A client that sends no session token** (before v0.5.8, or third-party) can, after its own
    restart, be without a tunnel to peers it cannot reach itself until their next PSK rotation
    (about 2 minutes); with `-withhold-from-old-clients` set, for longer (04 §5.2; 05 §7.4).
23. **Relays**: a v0.5.8 or later relay fails TLS without its name as SNI; with `serves` set it
    refuses other tranches; with `RELAY_REQUIRE_BIND_CHECK` it serves clients without
    `bind-check` on the stream only (07 §5.1, §6.5; 08 §7).
24. **Connection caps** (changed in v0.5.11): the 64-per-address cap now counts only connections
    that showed a node certificate (256 per IPv4 /24 or IPv6 /48). Browsers, enrolling clients and
    anything without a certificate share a separate pool of 8 per address (32 per /24) and are
    cut after 15 s idle or 5 minutes; many browsers behind one NAT need
    `-max-anon-conns-per-client` raised (03 §2.1; 13 §13.8).
25. **MTU** differs across versions (1280 from v0.5.8, 1420 before) and is not negotiated
    (05 §2.1).
26. **Open pages and scripts**: an SSH approval page from before v0.5.8 fails with "this page is
    out of date"; scripts that posted `{id}` to `/api/ssh/approve` must use the begin/finish pair;
    the `ssh-cert` refusal text changed (09 §4.1, §4.2.1).
27. **Store and backups are not readable by v0.5.7 or earlier** once v0.5.8 or later has served
    (13 §13.3.4, §13.5).
28. **Anonymous connections are short-lived** (v0.5.11): a client that keeps a connection without
    a client certificate (enrollment, or a node that doesn't present its certificate) is closed
    at its first idle moment after 60 s and at 5 minutes, and may be displaced by newcomers.
    Every client must retry on a new connection; a v0.5.11 client does (02 §8.5; 03 §2.1).
29. **Enrollment refusals that are new** (v0.5.11): a resent byte-identical `enroll/start` gets
    409; an ML-KEM key that isn't ML-KEM-768, or a WireGuard or ML-KEM key another node holds,
    is refused; a new name like `wpad`, `local` or a tranche's name is refused; at a pending cap
    the answer is 503 with `Retry-After: 30` (02 §3.4–§3.5, §5.3).
30. **Managed sshd on port 822 is not published** (v0.5.11): the client falls back to port 822,
    but the coordinator keeps only `ssh_port` 22 or ≥ 1024, so a node on 822 is published without
    an SSH port; peers' grants don't open tcp/822 and `subspace ssh` to it goes to port 22
    (09 §5.1–§5.2, §7).
31. **Touch every time from older `subspace ssh`** (v0.5.11): a v0.5.11 coordinator opens a touch
    window only for a caller that sends the `window_token` it was handed; a v0.5.10 or older
    client (or one that keeps no token) is asked for a touch for every certificate. A v0.5.11
    client keys its tokens by the target as typed, so `node` and its FQDN have separate windows
    (09 §4.2.2, §6.2, §8).
32. **Ticket key rotation and older relays** (v0.5.11): `rotate-ticket-key` gives v0.5.11 relays
    an overlap; relays before v0.5.11 ignore `previous_ticket_keys` and refuse bundles under the
    old key at once, so a node fails to register there until it has the new map (a rotation
    sends every node a new map at once, the key being part of the map digest) (08 §5, §10;
    07 §5.3).
33. **Scoped denylists** (v0.5.11): a relay is sent only the keys of tranches it serves. A relay
    before v0.5.8 doesn't enforce `serves`, so it could serve a node whose key would have been
    on the full list (08 §4.3, §6.1).
34. **Manifests without `expires` and `sequence`** are refused by v0.5.11 clients from
    2027-06-01T00:00Z (the message says "after"). Re-publishing a release older than v0.5.11
    with its original manifest stops working for them then; clients before v0.5.11 ignore the
    fields (10 §3.2).
35. **Coordinator rollback after a ticket key rotation**: a v0.5.10 coordinator reads a store
    with two ticket keys without error but may sign with the older one (not checked which);
    roll back from a backup taken before the rotation (01 §8.2; 13 §13.2.13).
36. **The gate configuration `version` changes once** when the coordinator is upgraded (the digest
    now covers `callback_origin`), so every waiting gate poll is answered once (11 §2.1).
37. **Refusal texts changed** (v0.5.11): store and CA failures, the enrollment key errors and
    the `ssh-cert` 428 text read differently; scripts must branch on status codes only (00 §8.4;
    02 §3.4; 09 §4.1).

## 6. Scope limits

- v0.1.x and v0.2.x client and coordinator internals are not specified; only v0.5.11's behavior
  toward them.
- `zeropoint` itself is described only as far as client and coordinator must serve it, plus the
  behavior changes that affect them.
- The web UI's HTML/CSS and the styled terminal output are informative; the web routes, cookies
  and WebAuthn ceremonies are normative (02 §8).
- Statements about what v0.5.0 – v0.5.10 components do come from the earlier contracts, the
  upstream history and the v0.5.11 code; no older binary was run for this contract.
- Citations were carried from `c1d59c4` to `133602a` by git's diff hunks; every citation whose
  lines a hunk touched was checked by hand, and every `path:LINE` resolves within its file at
  `133602a`.
