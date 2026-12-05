<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.5.12 — interface contract

This directory specifies every externally observable interface of subspace **v0.5.12**: wire
formats, HTTP APIs, cryptographic protocols, certificate profiles, timers, local interfaces and
the behavior each component must exhibit so that an independently built client, coordinator or
relay interoperates with the real v0.5.12 implementations of the other two.

v0.5.12 is a small fix release after [v0.5.11](../v0.5.11/README.md). §4 lists its three
changes; changes from v0.5.10 to v0.5.11 are in the v0.5.11 README §4, and earlier ones in the
v0.5.10 README §4. No wire format, frame, byte layout, JSON field or status code changed: the
`pqpsk` and `relayproto` vectors are those of v0.5.11. What changed is which `ssh_port` values
the coordinator keeps, which mesh names the client's DNS stub answers, and the text of the SSH
approval page.

**Release status:** tagged `v0.5.12` on 2026-12-05 (20:35 UTC; commit `c0f35a3`, the merge of
PR #38); client release signed (manifest `created` 2026-12-05T20:37:42Z, `expires`
2027-06-03T20:37:42Z, `sequence` 1796503062; both signatures verified for this contract, see
[10](10-release-and-update.md) and [`vectors/release/`](vectors/release/)). The release owner
reports that the coordinator offers it; this was not checked from a node for this contract, nor
which version the deployed coordinator and relays run.

## 1. Release identity

| Item | Value |
|---|---|
| Version string | `v0.5.12` (linked into `core.Version`) |
| Upstream commit | `c0f35a3` ("Merge pull request #38 from team-mirae/fix-v0.5.12"; one commit, `e1d4a08`), on top of v0.5.11 `133602a` |
| Released | 2026-12-05: tag `v0.5.12`; signed client manifest (Ed25519 + ML-DSA-65, `created` 20:37:42Z), see [10](10-release-and-update.md) |
| Toolchain | Go 1.27 (rebuilt for this contract with Go 1.27.4), `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.12"`, in an emptied environment (`GOFLAGS=`, `GOENV=off`, `GOWORK=off`, `GOTOOLCHAIN=local`) as `scripts/release.sh` does |
| Git tag | `v0.5.12` |

Reproducibility was verified: building commit `c0f35a3` (from `git archive v0.5.12`) with
`scripts/release.sh v0.5.12` gives the three `subspace` binaries byte-identical to the signed
manifest's hashes (all three match; none differs). `hyperspace`, `relay` and `zeropoint` are not
in any manifest; their hashes below are this contract's build, for reference.

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `fccb8f774ae7092f89a11ed46902cf7e5b2eee448185af811e9d9a119c198b83` (= manifest) |
| `subspace` | linux/amd64 | `20f1101d0058594e6a3d7d23e4ee8fed7ac723f0144e6c1c8feb6abc00a7cfca` (= manifest) |
| `subspace` | linux/arm64 | `40265cdce480f7816e7a2ce7746a1fe29f9d445db55a6e0ed93d1e71cbb9b6b8` (= manifest) |
| `hyperspace` | linux/amd64 | `91d682e8100718b74e70eec9bf47333ee062293a61204affa6045d3c49d256e8` |
| `hyperspace` | linux/arm64 | `8421895c0ae7f2ed2d432cc4c6f0919b29b0153194b5bdfbe0205160c25fb4b5` |
| `relay` | linux/amd64 | `714c06bceb653257ad1a7bb18b12a2e8c1430a4ef071bf70c244b5dffeb836d8` |
| `relay` | linux/arm64 | `5f522f941aad7376bf70e7e19e26a582dd9aa5e48f0aef85bb337ef8e4670fb7` |
| `zeropoint` | linux/amd64 | `e75476726b78b8aab3645d68af7718a4a4f6468b5634c92bd19bdc12309a33b9` |
| `zeropoint` | linux/arm64 | `a5d4a74d734406663101f7728e23c528b3aa2d1ae9e0cce2e42f9b43cf904a80` |

The `relay` and `zeropoint` binaries differ from v0.5.11's only by the version string; no code
they are built from changed.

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
| — | [vectors/release](vectors/release/) | The real signed v0.5.12 manifest (with `expires` and `sequence`) and both signatures |

**Vectors.**

- `pqpsk` and `relayproto`: unchanged from v0.5.11. Both generators, run against `c0f35a3`
  (`go run .` in the vector directory, with `go.mod`'s `replace` pointing at an upstream
  checkout), print their `expected-output.txt` byte for byte; only the `go.mod` comments name the
  new commit.
- `release`: the signed v0.5.12 manifest from the upstream release directory. With upstream
  `release.Verify` (at `c0f35a3`, production keys) both signatures verify and the manifest parses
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
Statements marked **Interop note:** describe real v0.5.12 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`) differ from what v0.5.12 does; this contract follows
the code. Mixed-version behavior is in each chapter's interop notes and in 00 §9, 03 §9, 06 §10,
07 §13.1, 08 §10, 09 §8, 11 §9 and 12 §12.2.7.


## 4. Changes since v0.5.11

All in v0.5.12. "Where" names the chapter section that specifies the change. Rows marked † are
security-relevant and summarized for implementers in §4.1.

| Component | Change | Where |
|---|---|---|
| Coordinator | A reported `ssh_port` of **822** is kept, as well as 22 and ≥ 1024 (anything else is still stored as 0). 822 is the managed sshd's fallback when 41822 – 41837 are taken (v0.5.11 client). A v0.5.11 coordinator stored 0 for it, so the node was published without a managed sshd, peers' grants didn't open tcp/822, `SSHCertResponse.port` was absent and `subspace ssh` went to port 22. Now the port is published, opened wherever policy grants tcp/22 toward the node, and returned with each SSH certificate | 03 §5.1, §5.3, §9; 04 §2.8, §6.1; 09 §5.1, §5.2, §7, §8 |
| Client † | Mesh DNS stub: a service name **under** a node whose name is `wpad` or `isatap` (`<svc>.wpad.<tranche>.<mesh>`, `<svc>.isatap.<tranche>.<mesh>`) is NXDOMAIN; v0.5.11 answered it with the node's address. The bare name and a service name whose first label is `wpad`/`isatap` were already NXDOMAIN (v0.5.11). This matches docs/spec.md §0. Only nodes enrolled under these names before v0.5.11 are affected; new nodes can't take them | 04 §14.1, §16 |
| Coordinator (web) | The SSH approval page (`/ssh-approve`) describes the v0.5.11 touch window: it ends 10 minutes after the touch, does not slide, and covers only the same local user on the same device, target and login. Text only; the page's routes, script and API are unchanged | 09 §4.2.1, §7 |

Nothing else changed: `git diff v0.5.11 v0.5.12` touches five files, the three above
(`server/coord/nodeapi.go`, `client/meshdns/meshdns.go`, `server/web/templates/ssh.html`) and
their tests (`server/coord/report_internal_test.go`, `client/meshdns/names_test.go`).

### 4.1 Security-relevant changes

**Client** (including clients built elsewhere from this contract)

1. DNS stub: MUST NOT answer from the mesh any name whose first label is `wpad` or `isatap`, nor
   any service name under a node of that name (`<svc>.wpad.<tranche>.<mesh>`); both are
   NXDOMAIN (04 §14.1). A client built from the v0.5.11 contract answered the latter.

**Coordinator**

2. Not security-relevant, but required for SSH to work: MUST keep a reported `ssh_port` of 822
   (03 §5.3; 09 §5.1). A coordinator built from the v0.5.11 contract drops it.

### 4.2 What an implementation built from the v0.5.11 contract must change

| Component | Requirement | Where |
|---|---|---|
| Coordinator | **MUST** keep `ssh_port` 822 (as well as 22 and ≥ 1024), publish it in peers' maps, map tcp/22 grants onto it and return it in `SSHCertResponse.port` | 03 §5.3; 04 §2.8, §6.1; 09 §5.1 |
| Client | **MUST** answer `<svc>.wpad.<tranche>.<mesh>` and `<svc>.isatap.<tranche>.<mesh>` with NXDOMAIN | 04 §14.1 |
| Client | Optional: nothing to change for port 822; a client already connects to whatever `SSHCertResponse.port` names and accepts any `ssh_port` in a peer's map. A client that runs a managed sshd MAY fall back to 822 when its high ports are taken, now that v0.5.12 coordinators publish it | 09 §5.2, §8 |
| Coordinator (web) | Optional: a coordinator with its own UI SHOULD describe the touch window as 09 §4.2.2 has it (10 minutes after the touch, not sliding, same local user, device, target and login) | 09 §4.2.1 |
| Relay, zeropoint | Nothing | — |

**Mixed deployments.** Any mix of v0.5.11 and v0.5.12 components works; no field, message or
store format changed, and either version of the coordinator can be rolled back to the other.
The order matters only for the two fixes:

- **Port 822** is fixed by the coordinator alone. A v0.5.11 or v0.5.12 client whose managed sshd
  fell back to 822 is published by a v0.5.12 coordinator from its first sync after the
  coordinator's upgrade (the coordinator keeps live state in memory, so every node reports again
  after the restart); peers of any version then get tcp/822 in their maps and the port in
  `SSHCertResponse.port`. Rolling the coordinator back to v0.5.11 hides the port again.
- **`<svc>.wpad.…`** is fixed per client: a v0.5.11 node still answers service names under an
  existing `wpad` or `isatap` node until it is updated. The coordinator plays no part. Renaming
  such a node (`hyperspace node rename`) closes the hole for every client version.
- **Approval page:** served by the coordinator; the text follows its version, whatever the
  clients run.

## 5. Interop hazards worth knowing first

These are collected from the chapters; each is detailed where cited. Numbers 1 – 27 are those of
the v0.5.10 contract, 28 – 37 those of the v0.5.11 contract; 38 is new in v0.5.12.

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
    Every client must retry on a new connection; v0.5.11 and later clients do (02 §8.5; 03 §2.1).
29. **Enrollment refusals that are new** (v0.5.11): a resent byte-identical `enroll/start` gets
    409; an ML-KEM key that isn't ML-KEM-768, or a WireGuard or ML-KEM key another node holds,
    is refused; a new name like `wpad`, `local` or a tranche's name is refused; at a pending cap
    the answer is 503 with `Retry-After: 30` (02 §3.4–§3.5, §5.3).
30. **Managed sshd on port 822 is not published by a v0.5.11 coordinator** (resolved in v0.5.12
    for v0.5.12 coordinators): v0.5.11 and later clients fall back to port 822, and a v0.5.12
    coordinator keeps and publishes it. A **v0.5.11** coordinator keeps only `ssh_port` 22 or
    ≥ 1024, so there a node on 822 is published without an SSH port; peers' grants don't open
    tcp/822 and `subspace ssh` to it goes to port 22. Upgrade the coordinator to fix it; rolling
    it back to v0.5.11 brings the hazard back (09 §5.1–§5.2, §8).
31. **Touch every time from older `subspace ssh`** (v0.5.11): a v0.5.11 or later coordinator opens a touch
    window only for a caller that sends the `window_token` it was handed; a v0.5.10 or older
    client (or one that keeps no token) is asked for a touch for every certificate. A v0.5.11 or later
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
34. **Manifests without `expires` and `sequence`** are refused by v0.5.11 and later clients from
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
38. **Service names under a `wpad` or `isatap` node** (v0.5.12): a v0.5.12 client answers
    `<svc>.wpad.<tranche>.<mesh>` with NXDOMAIN; a v0.5.11 or older client still resolves it to
    the node (and clients before v0.5.11 also answer the bare name). Only nodes enrolled under
    these names before v0.5.11 matter; rename them (04 §14.1).

## 6. Scope limits

- v0.1.x and v0.2.x client and coordinator internals are not specified; only v0.5.12's behavior
  toward them.
- `zeropoint` itself is described only as far as client and coordinator must serve it, plus the
  behavior changes that affect them.
- The web UI's HTML/CSS and the styled terminal output are informative; the web routes, cookies
  and WebAuthn ceremonies are normative (02 §8).
- Statements about what v0.5.0 – v0.5.11 components do come from the earlier contracts, the
  upstream history and the v0.5.12 code; no older binary was run for this contract.
- Citations were carried from `133602a` to `c0f35a3` by git's diff hunks (21 citations moved,
  all into `server/coord/nodeapi.go` and `client/meshdns/meshdns.go`); every citation whose lines
  a hunk touched was checked by hand, and every `path:LINE` resolves within its file at
  `c0f35a3`.
