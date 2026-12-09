<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.8 — interface contract

This directory specifies every externally observable interface of subspace **v0.5.8**: wire
formats, HTTP APIs, cryptographic protocols, certificate profiles, timers, local interfaces and
the behavior each component must exhibit so that an independently built client, coordinator or
relay interoperates with the real v0.5.8 implementations of the other two.

v0.5.8 is a large security, performance and cost release on top of [v0.5.7](../v0.5.7/README.md)
(upstream's round-4 review). Every new wire element is optional and negotiated, so v0.5.7
clients, relays and coordinators keep working next to it: new sync request fields and
capabilities, ML-KEM keys named by hash, a session token that tells peers a node restarted,
per-relay tickets, a relay bind check and a second punch message, a tunnel MTU of 1280, and
peers a node may only answer reduced to keys and mesh addresses (between two v0.5.8 nodes, or
for all once the coordinator is told no older client is left). Node certificates renew
idempotently and are re-admitted for 30 days after they expire. Clients before v0.3.0 no
longer get a PQ PSK. §4 lists the changes and what mixed deployments see; for earlier changes
see [v0.5.7](../v0.5.7/README.md#4-changes-since-v056) and the versions before it.

**Release status:** deployed on 2026-11-26 (UTC) in this order: the coordinator (serving
v0.5.8 from 16:31:17Z), relay `cafe24` (linux/amd64, from 16:31:54Z), relay `aws`
(linux/arm64, from about 16:33:12Z), the client release (signed manifest, `created`
2026-11-26T16:33:53Z, published at about 16:42Z), the node clients that upstream operates by
`subspace update` (public-edge and companion at about 16:42Z, the gate host at about 16:50Z),
and zeropoint on the gate host (serving v0.5.8 from 16:50:36Z). The coordinator runs without
`-withhold-from-old-clients` (§4, 04). The signed manifest has no `windows/amd64` and no
`android` file; those clients are built from this contract in other repositories and were
still v0.5.7 at release.

## 1. Release identity

| Item | Value |
|---|---|
| Version string | `v0.5.8` (linked into `core.Version`); coordinator, relays, zeropoint and updated node clients print it |
| Upstream commit | `f90ed2f` ("Merge pull request #33 from team-mirae/security-fixes-4"), tag `v0.5.8` |
| Released | 2026-11-26: coordinator serving from 16:31:17Z; relay `cafe24` from 16:31:54Z; relay `aws` from about 16:33:12Z; signed client manifest (Ed25519 + ML-DSA-65, `created` 16:33:53Z), see [10](10-release-and-update.md); zeropoint from 16:50:36Z |
| Toolchain | Go 1.27.4, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.8"` |
| Git tag | `v0.5.8` (annotated, on `f90ed2f`; the first upstream tag since `v0.1.4`) |

Reproducibility was verified: commit `f90ed2f` was built twice with the flags above (once for
the binaries deployed by hand, once by the publishing script), and both builds gave
byte-identical binaries for every platform. Every binary copied to a host was checked against
these hashes on the host before it was installed.

| Binary | Platform | SHA-256 | Deployed |
|---|---|---|---|
| `subspace` | darwin/arm64 | `d681e6f74202f74f7388524bff3d0a65888c4a14fef78c6068405834c91c4189` | signed release |
| `subspace` | linux/amd64 | `49d36c733a273f700f3ac82eb5472a162f5a6d92100db32d144411fbb8e7e97c` | signed release |
| `subspace` | linux/arm64 | `c3f827541ca71cb9200f883dc8e74d05ae1cfbfe4ad9ceeae39819cb4fcb61d3` | signed release |
| `hyperspace` | linux/amd64 | `9f5711b48c56b1aa3763408ab5c9f695266ddb789c5492fa85ef0cb72cb32dad` | no |
| `hyperspace` | linux/arm64 | `3c9dc4386cee7c21edc5a1368c9bb69eef60b4c55fc6bdf657479bfdd4e43918` | yes: the coordinator, serving from 2026-11-26 16:31:17Z; hash checked on the host |
| `relay` | linux/amd64 | `7a052841d204ef2bb004363fac80cd36e7dda748d6ea63bc0ec876cae578b8ff` | yes: relay `cafe24`, from 2026-11-26 16:31:54Z; hash checked on the host |
| `relay` | linux/arm64 | `1047d05138920086c39b638cbcf26fdd186466e5a52d188ce9c71e4c78b93920` | yes: relay `aws`, from about 2026-11-26 16:33:12Z; hash checked on the host |
| `zeropoint` | linux/amd64 | `8e84ba719128378eb2b50ce366b83ec0d93ff008dceb7c04399b165dc9a0f023` | no |
| `zeropoint` | linux/arm64 | `d3768ecf3cc51433f5c38566d9b33d35df06dee2a55d0934c6108043c3e26d96` | yes: the gate host, from 2026-11-26 16:50:36Z; hash checked on the host |

Only the `subspace` binaries are in the signed update manifest; `hyperspace`, `relay` and
`zeropoint` are deployed by hand. Upstream's `scripts/release.sh` now builds all four.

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
| — | [vectors/pqpsk](vectors/pqpsk/) | Deterministic PQ PSK test-vector generator (the exchange, InitAuth, refusal of the retired v1 types and of a plain Init2, 1200-byte fragments) and expected output |
| — | [vectors/relayproto](vectors/relayproto/) | Independent builder for every `relayproto` v2 frame (BindCheck, BindAck and Punch2 included) and the punch keys, checked against upstream |
| — | [vectors/release](vectors/release/) | The real signed v0.5.8 manifest and both signatures |

## 3. What to read to build one component

All three: **00, 01** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps) |
| **Coordinator** (`hyperspace`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (what clients do with `client_version`) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real v0.5.8 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`) differ from what v0.5.8 does; this contract follows
the code. Mixed-version behavior toward v0.2.x components is in each chapter's interop notes and
in the new sections 09 §8, 11 §9 and 12 §12.2.7.

## 4. Changes since v0.5.7

Every row is one change an implementer or operator can observe. Rows marked *Client* describe
what upstream's client does; an independent client that wants the same benefit implements it,
and one that doesn't still interoperates unless the row says otherwise.

| Component | Change | Where |
|---|---|---|
| Coordinator | **Node certificates no longer lock a node out.** Every issued certificate is recorded; the previous one stays good until the new one is first used, plus 1 min; a repeated renewal returns the same chain; the current or previous certificate renews up to 30 days after it expired; for 7 days after a restore a newer certificate the store doesn't know is adopted (`node.renew.adopt`). `hyperspace node reauthorize <node> [-days N]` extends a node's key expiry; status warns 30, 7 and 1 days before | 01 §3.4, §5.2, §9; 00 §2.1 |
| Coordinator | **All of a node's certificates are revoked together** on transfer, demotion, deletion and now rename (at once) | 01 §7 |
| Coordinator | **Enrollment reveals no names.** `enroll/start` refuses a foreign `Origin` (403) and checks only the tranche's form; approval gives one refusal for an unknown tranche, a forbidden one or another user's name; a user owns at most 100 nodes; the issued key must be the request's | 02 §3.1, §3.4, §5.3 |
| Web | **Sign-in hardened.** Limits per address prefix and per user; pending ceremonies capped; decoy credentials derived from the KEK and verified at equal cost; a step-up replaces the session; keys capped at 10 (plus 5 a day); a new registration link voids older ones; suspension ends sessions. Static assets under content-hashed names | 02 §6–§8 |
| Client | **Enrollment.** `logout` cancels a pending enrollment; a repeated `up` is compared with the pending one; an enrolled node refuses a different `--fingerprint`; an empty one is an error; no certificate for another key is stored or used | 02 §2, §3.7, §4.3, §5.5; 01 §8.6 |
| Client | **Version gates.** The v0.3.0 gate is gone (unauthenticated PQ Inits are refused). A `v0.5.8` gate, applied only to exact `vX.Y.Z` versions in the map, selects two-fragment PQ Inits and Punch2. Builds `vX.Y.Z-N-g<hex>[-dirty]` order after their release | 00 §6, §9 |
| Node API | **TLS 1.3 only, connection caps, body deadline.** The coordinator, the pinned client and the enrollment client all require TLS 1.3. The HTTPS listener takes 1024 connections, 64 per client address (an IPv6 client is its /64; a /56 gets twice that, an IPv6 /48 or IPv4 /24 four times). An HTTP/2 connection carries at most 32 streams, headers are capped at 64 KiB, and a request body must arrive within 15 s (else 400) | 03 §2.1, §3 |
| Node API | **Several certificates per node; 409 means "renew only".** A certificate expired up to 30 days passes the handshake. The certificate a renewal was asked with stays valid until the new one is first used, plus 1 min. Expired, superseded and retired certificates get 409 on every call except `renew` (and SSH and release calls); 401 means the certificate will never be accepted again | 03 §2.2, §2.3; 09 §4.1; 10 §6.1 |
| Node API | **Renewal is idempotent.** Asking again with the same certificate returns the same chain (new `renewal` table). A restored store adopts newer certificates for 7 days. At most 12 node certificates per node | 03 §7 |
| Sync | **New optional request fields `caps`, `report_hash`, `need_kem`, `instance`.** `instance` is a 16-hex-character token per tunnel session (the coordinator keeps 1–32 characters of `a-z0-9`). A change of `instance` or `mapped` is a live-state change | 03 §5.1–5.3 |
| Sync | **Capabilities in the `Subspace-Sync-Caps` header: `kem-hash`, `report-hash`.** With `kem-hash`, peers' ML-KEM keys come as `mlkem_static_sha256` and a client lacking one asks again with `need_kem`. With `report-hash`, the report may be replaced by its `ReportDigest` (exact definition and a worked example in 03 §5.10.2); an unknown hash is answered **428**. A client may send a hash only after a 200/204 that advertised the capability | 03 §5.10 |
| Sync | **Start hold, resend limit, pacing on every build.** After a coordinator restart, nodes holding a map wait 5 s for one built when everyone has reported. A node that says it lacks the map it was sent gets it once at once, then at most once a minute. Commits to tables no map reads (credentials, sessions, links, relay usage, renewal, restore) wake no long-poll | 03 §5.4, §5.5, §5.9 |
| Client | **401 no longer ends syncing.** The client fails closed and asks again after 30 s, doubling to 15 min. A 204 within 5 s is backed off; syncs start at least 1 s apart; 409 on any call starts one renewal, during which no sync is sent; failed renewals retry after 1 min doubling to 1 h. A lease ends at the wall clock or the monotonic time it had left, whichever is first | 03 §6, §7.1; 05 §5.1 |
| Map | **Reply-only peers (`may_open: false`) carry only node id, keys and mesh addresses — between two nodes that both send `instance`.** If either node of the pair sends none, the entry is what v0.5.7 sent, still without ports, DNS record or token. `hyperspace serve -withhold-from-old-clients` trims the entry for every pair (off at release) | 04 §5 |
| Map | **`mlkem_static_pubkey` is omitempty; `mlkem_static_sha256` added. `Peer.instance` goes only to peers that may open connections.** A change of a peer's `instance`, or of its `client_version`, means it started over: upstream's client replaces the PSK at once, asks for a WireGuard handshake when it is installed, drops the old session on the kernel datapath, and sends one UDP byte to the peer's `mesh_ip4` port 9 to start it | 04 §5.3, §5.4, §12.6; 05 §5.9; 06 §7.10 |
| Map | **Per-relay tickets and served tranches.** New `relay_tickets` (one bundle per relay, by name, `Tickets.relay` set) and `Relay.serves`; the legacy `tickets` bundle is still sent | 04 §7; 07 §5.2–5.3; 08 §6.2 |
| Map, policy | **Observations only confirm reported addresses; candidates are reordered.** Nothing opens out of a gate tranche except a route; `restrict_scope` `*` no longer lifts a restriction; `revoked_serials` lists every live certificate of an inactive node | 04 §2, §4, §6 |
| Client | **Mesh ranges must be private end to end** (canonical, /8 or narrower, at most 8); mesh addresses outside them are not used and a peer with none is not configured. A coordinator up to v0.5.6 sends no `mesh_ranges`, so a v0.5.8 client configures no peers with it | 04 §11; 05 §5.2, §5.3 |
| Datapath | **Tunnel MTU 1280 everywhere (was 1420); padding stops at the MTU.** A full packet is 1312 B on the wire and fits one datagram through a relay and over IPv6 | 05 §2.1, §3, §5.10 |
| Datapath | **Session and key ages count time asleep** (larger of monotonic and wall-clock differences). The userspace device fires timers when due (no 250 ms tick), jitters handshake retries, counts only valid-mac1 initiations toward cookie mode, answers a packet for a mesh address no peer has with ICMP unreachable (rate limited), and restarts the session after 8 failed reads in a row | 05 §6, §7.2, §8.1, §5.4, §11 |
| Datapath | **A PSK that fails closed drops the peer's WireGuard sessions at once** on both datapaths (v0.5.7 let them run up to 180 s); an ML-KEM key change fails closed at once | 05 §7.3; 06 §7.2, §7.6 |
| Client | **Persistent keepalive only toward peers the map lets open connections here, and only behind NAT** (v0.5.7: to every peer) | 05 §5.6 |
| Client | **Path selection by traffic counters; new candidate order; leaving a relay without a punch.** On the userspace datapath a relayed peer's WireGuard datagrams are also sent to one direct candidate for 1 s at growing intervals. The path loop is event-driven (1 s while data passes, idle with no peers). A relay is passed over only after 3 silent 15 s rounds | 05 §4.1–4.2, §11; 07 §11 |
| Client | **Userspace filter drops own packets on a revoked flow; TCP flows seen both ways live 24 h; nftables replaced only on change.** DNS stub on UDP and TCP or not at all, hook checked on events and every 5 min; sleep and network changes trigger a kick (new control client, relay re-registration, path search, `KickAll`) | 05 §9–§11; 04 §13–§14 |
| PQ | **A plain Init2 is answered by no one** (only InitAuth): clients before v0.3.0 get no PSK from a v0.5.8 node | 06 §3, §6.2, §7.2, §10.2 |
| PQ | **Two 1200-byte fragments accepted alongside three of 1100.** The 1200 form is sent only as the first attempt to a peer whose map says v0.5.8 or later; retries use 1100 and a Resp2 uses its Init's form. Largest datagram 1209 B | 06 §6.1, §6.2, §7.9, §9.5 |
| PQ | **Either side rotates; the side without the lower key starts 8 s late** (at 128 s). A relay is never the only target while direct addresses exist; reassembly is limited per IPv4 address / IPv6 /64 / relay address; trial-MAC budgets per source and in all; Acks resent only for a byte-identical InitConf; the timer is deadline-driven; clock skew is logged | 06 §6.2–6.3, §7.1–§7.11 |
| Relay protocol | **New frames BindCheck 0x12, BindAck 0x13, Punch2 0x32** (layouts and vectors in 07). A receiver must ignore frame types it doesn't know. `AppendStream` refuses frames of 0 or over 65535 bytes | 07 §3.1, §3.11, §3.13–3.14, §4 |
| Relay protocol | **`caps` in `RelayRegister`/`RelayRegistered`; only `bind-check` exists.** In a `bind-check` session BindCheck/BindAck replace Bind, Keepalive and Echo, and the relay delivers over UDP only to an address that echoed its last nonce within 60 s. `RELAY_REQUIRE_BIND_CHECK=true` (off by default) gives sessions without it no UDP binding | 07 §5.2, §5.4, §6.1, §6.5; 08 §9 |
| Relay | **Refuses ticket bundles for another relay and nodes of tranches it doesn't serve.** Sends its certificate only for its own SNI; connection pacing per source and per IPv6 /48; Echo and Status budgets; the cap day only moves forward | 07 §2, §5.1, §5.3, §6.3, §7–§9 |
| Client | **Punch2 only to peers whose map entry says v0.5.8 or later**; old Punch otherwise. Re-registers with a relay only when the bundle says something new, at half its life, or 30 s before expiry, never within 1 min | 07 §6.3, §10, §11.2 |
| Coordinator | **Relay and gate configuration versions are digests** (compare for equality only). Deleted nodes' keys stay in relays' denylists for 24 h; relay sync wakes at key-expiry instants | 08 §4.2–4.5; 11 §2.1 |
| SSH | **A touch approval is a WebAuthn assertion bound to the one request** (`POST /api/ssh/approve/begin`, then `/api/ssh/approve` with `{id, ceremony, credential}`); a fresh session alone approves nothing. `principal` and `ssh_as` must be POSIX login names (1–32 of `[A-Za-z0-9._-]`, no leading `-`). A certificate is never refused for lack of an audit record (`/healthz` 503 instead) | 09 §3.1.3, §4.1–4.3 |
| SSH | **`setup-host` checks the effective config per account (`sshd -T -C …`)** and refuses an overriding `Match`. The managed sshd is reconciled on events, and on Linux not started while the mesh address is unshielded | 09 §5.1, §5.5–5.7 |
| Release | **Release files are also served gzip-compressed** when `Accept-Encoding` allows and there is no `Range`; the manifest hash and size are over the decoded bytes. Publishing keeps the newest 3 releases and the current one; pruned versions 404 | 10 §4.2, §5.1–5.3 |
| Release | **`release.Order` places `vX.Y.Z-N-g<commit>` builds between releases**; `subspace update` refuses an unorderable running version (`dev`) unless the daemon runs with `-allow-dev-update`. Publishing uploads over `subspace ssh` to the coordinator node | 10 §3.1, §6.1–6.2, §7 |
| Gate | **Gate configuration is a long-poll** (`known_version` and `lease_expires` in the request; held up to 55 s; 204 at the deadline; 429 for a replaced poll). New `GateRoute.cross_origin` and `compress`; routes whose rules don't check are left out | 03 §4; 11 §2–§3 |
| zeropoint | **A rate or jail that doesn't parse closes the route (503)** instead of defaulting; `zeropoint routes` prints why a route isn't served. Cross-origin writes and WebSocket upgrades on `user`/`mesh` routes get 403 unless `cross_origin`. Limits per route and client at /64, /56 and /48; in-flight cap; more headers stripped; 413 before the upstream sees an oversize body; WebSockets end with the session | 11 §4, §7 |
| Local interfaces | **CLI socket requests are bounded** (64 KiB, 10 s to send, 30 s per call; connection caps per class). New status fields `key_warning`, `route_errors`, `guard_error`; `cert issue` refuses a directory others can write to; `-log FILE`; output is escaped | 12 §12.1–12.2, §12.5–12.6 |
| Coordinator | **Store tables `tombstone`, `renewal`, `restore`; SSBK2 backups** (`restore -newer-than`, `backup -keep`, default 30); `/healthz` can answer 503; `serve` refuses a KEK or `.env` others can change and takes `-withhold-from-old-clients`, `-max-conns`, `-max-conns-per-client`; new host commands `node reauthorize`, `node restrict`, `route edit`; `node list` has a CLIENT column | 12 §12.3; 13 §13.2–13.11 |

Upstream's `docs/spec.md` §10 and `docs/relay.md` ("v0.5.8 additions") describe these
changes; where they and the code differ is recorded in the chapters' "Docs vs code"
sections. Test vectors: every v0.5.7 line is unchanged. The PQ generator now expects no
answer to a plain Init2 and adds a block for 1200-byte fragments (06 §9); the relay
generator adds BindCheck, BindAck and Punch2 (07 §16). The release vector is the signed
v0.5.8 manifest.

**Mixed deployments.** Every new element is optional and negotiated, and upstream ran its
Docker mesh test with v0.5.7 nodes above and below v0.5.8 nodes on a v0.5.8 coordinator
(pings as policy allows, SSH both ways, v0.5.7 to v0.5.7). What each side sees of the other:

- *v0.5.7 clients, v0.5.8 coordinator.* They get v0.5.7-style map entries for every pair
  that includes them (they send no `instance`), full ML-KEM keys (they advertise no
  capability) and the legacy ticket bundle. New 409 answers reach them: after a rename, with
  a superseded certificate, or one expired up to 30 days; they renew on a sync 409, but
  their SSH, service and gate calls fail until then. They must speak TLS 1.3. With
  `-withhold-from-old-clients` set they get bare entries (name, FQDN and tranche empty) and
  a v0.5.7 node can be without a tunnel for minutes after either end restarts: keep it off
  while any remain.
- *v0.5.8 clients, v0.5.7 coordinator.* No report or key hashing, no restart tokens, no
  per-relay tickets: they work as v0.5.7 clients did. A coordinator before v0.5.7 sends no
  `mesh_ranges`, and a v0.5.8 client then configures no peers.
- *Between peers.* A v0.5.8 node speaks the old punch and the 1100-byte fragments to a
  v0.5.7 peer and re-keys it at once only when its version changes (an update), not on a
  plain restart. A v0.5.7 peer receives some WireGuard datagrams twice (direct and relayed);
  its replay window drops the copy. Tunnel MTUs differ (1420 vs 1280): TCP is unaffected
  (MSS); UDP or ICMP packets of 1281–1420 bytes from a v0.5.7 node toward a v0.5.8 node
  were not tested. Clients before v0.3.0 get no PSK from any v0.5.8 node.
- *Relays.* A v0.5.7 client on a v0.5.8 relay works as before (no `caps`: Bind and Echo)
  unless `RELAY_REQUIRE_BIND_CHECK=true`, which leaves it stream-only deliveries. A v0.5.8
  client on a v0.5.7 relay falls back to Bind and Echo. A v0.5.7 relay ignores `serves`.
- *zeropoint.* A v0.5.8 zeropoint behind a v0.5.7 coordinator refuses cross-origin writes on
  every `user` route with no way to opt out; long-poll fallback is safe in every
  combination.
- *Rolling back.* A v0.5.7 coordinator refuses a store with the new tables and can't read
  SSBK2 backups: restore the backup taken before the upgrade.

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
8. **Expired node certificates** fail the TLS handshake on coordinators up to v0.5.7, so a
   node offline for more than 7 days had to re-enroll. A v0.5.8 coordinator lets a
   certificate expired up to 30 days through the handshake and answers it 409 everywhere
   except `renew`, which renews it (01 §5, 03 §2.3, §7). Past 30 days, re-enroll.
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
    (06 §10.2). Since v0.5.8 the same holds for clients before v0.3.0, whose Inits are
    unauthenticated (item 51).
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

51. **Clients before v0.3.0 get no PSK from v0.5.8 nodes** (new in v0.5.8): a plain Init2 is
    answered by no one, whatever the map says. They enroll and stay listed, with a PQ PSK of
    `never` (06 §10.2).
52. **TLS 1.3 only** (v0.5.8 coordinator and relays' coordinator connection): a client whose TLS
    stack can't negotiate 1.3 can't enroll or sync at all. Go's `crypto/tls`, which the
    Windows and Android clients use, can (03 §2.1).
53. **409 is not 401** (v0.5.8 coordinator): 409 means "renew, then ask again" and is sent for a
    certificate expired up to 30 days, superseded, or retired by a rename, transfer or
    demotion; 401 means the certificate will never be accepted. A client that treats 409 as
    fatal loses the mesh at its next renewal (03 §2.3, §6).
54. **Reply-only entries can be bare** (v0.5.8 coordinator): between two nodes that both send
    `instance`, and for everyone once the coordinator runs with `-withhold-from-old-clients`,
    a peer the node may only answer comes with keys and mesh addresses only (`name`, `fqdn`,
    `tranche` empty, no endpoints, no PQ port). A client must configure such a peer anyway,
    learn its endpoint from its handshake, and may carry it through any relay. A client that
    sends `instance` must also act on peers' `instance` changes (re-key at once and start the
    handshake), or a restarted lower node can't reach it until the next rotation (04 §5,
    05 §5.9, 06 §7.10).
55. **Report and key hashes are opt-in and must be exact** (v0.5.8): a client that sends
    `report_hash` must compute `ReportDigest` byte for byte (03 §5.10.2); a wrong one costs a
    428 and a full report. One that advertises `kem-hash` must keep peers' ML-KEM keys and ask
    with `need_kem` for those it lacks (03 §5.10).
56. **Tunnel MTU 1280** (v0.5.8): v0.5.8 nodes use 1280 against v0.5.7's 1420. TCP adapts by
    MSS; datagrams of 1281–1420 bytes between versions were not tested (05 §2.1).
57. **New relay frames** (v0.5.8): BindCheck, BindAck and Punch2 reach only peers and relays that
    negotiated or are known to take them, but a receiver must drop frame types it doesn't know
    rather than close the session (07 §3.1, §4). With `RELAY_REQUIRE_BIND_CHECK=true` a client
    that doesn't negotiate `bind-check` gets deliveries on its TLS stream only.
58. **Login names are checked** (v0.5.8 coordinator): an SSH principal or `ssh_as` entry that isn't
    a POSIX login name (1–32 of `[A-Za-z0-9._-]`, no leading `-`) is answered 400. A client that
    defaults the login to a local account name such as `First Last` or `DOMAIN\user` must ask
    for one (09 §3.1.3).
59. **Release files may come gzip-compressed** (v0.5.8 coordinator) when the request accepts
    gzip: hash and size in the manifest are over the decoded bytes. A client that sends
    `Accept-Encoding: gzip` must decode before checking (10 §4.2).
60. **Coordinator rollback is one-way** (v0.5.8): v0.5.7 refuses a store with the new tables and
    can't read SSBK2 backups. Keep the backup taken before the upgrade (13 §13.5).

## 6. Scope limits

- v0.1.x and v0.2.x client and coordinator internals are not specified; only v0.5.8's behavior
  toward them.
- `zeropoint` itself is described only as far as client and coordinator must serve it, plus the
  behavior changes that affect them. Its own request handling is summarized informatively in
  11 §7, which records v0.5.8's changes to route rules, cross-origin requests, limits and
  WebSockets.
- Upstream's operating procedures (deployment runbook, AWS templates, publishing script) are
  informative where they are cited (10 §7); they are not interfaces.
- The web UI's HTML/CSS is informative; its routes, cookies, and WebAuthn ceremonies are normative
  (02 §8).
