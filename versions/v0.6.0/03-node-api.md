<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 03 — Node API (`/api/v1/...`)

Release: **v0.6.0** (upstream commit `3724ec6`, tag `v0.6.0`, branch `main`). Copyright (c) 2026,
Mirae Research.

This document specifies every HTTP endpoint a node (client daemon `subspace`, the relay
binary, or a gate host's daemon serving `midway`) calls on the coordinator (`master`). It fixes
the transport (including the coordinator's mesh TLS identity), the authentication rules,
the per-node rate limits, each request and response body, every status code, the long-poll
semantics of `node/sync`, map versions and leases, and the client's retry, backoff and
timeout behaviour.

The *contents* of a network map (how the coordinator computes it and how a client applies
it) are in [04-netmap-and-policy.md](04-netmap-and-policy.md). Enrollment is in
[02-enrollment-and-web.md](02-enrollment-and-web.md); relay sync in
[08-relay-coordinator.md](08-relay-coordinator.md); SSH in [09-ssh.md](09-ssh.md);
releases in [10-release-and-update.md](10-release-and-update.md); gate configuration in
[11-midway.md](11-midway.md). Certificate profiles are in [01-pki.md](01-pki.md).

Citations are `path:LINE` relative to commit `3724ec6` (tag `v0.6.0`, branch `main`). This network
has no compatibility with v0.5.14 and earlier (§9): v0.5.15 is the first version tag on the network
that the v0.6.0-next contract described, and where that contract says "v0.5.x" it means the network
before it.

**Changes in v0.6.0 in this chapter** (upstream `v0.5.22..v0.6.0`, 10 commits; README §4). No path,
request, field, header or capability changed. What a client can meet that is new:

- *The connection.* An HTTP/2 request counts until the coordinator is done with it, also one the client gave up; the
  next one is read when there is room for it. What a connection without a current node certificate sends is read at a
  pace. A request has at most 224 header fields (§2.1).
- *A stop.* A long poll that waits when the coordinator stops is answered **503** with `Retry-After: 1` (§5.4, §5.7).
- *New reasons for a 429:* a long report while another of the same node is being read (§5.3), and the release files of
  one owner's nodes together (§3.1).
- *Waiting for a map.* The whole maps of one owner's nodes go out at one a second once they have had 3000 (§3.1, §5.4).
- *`enroll/poll`* refuses a foreign `Origin` with 403, as `enroll/start` does (§4).

**Changes in v0.5.22 in this chapter** (upstream `v0.5.21..v0.5.22`, 11 commits; README §4). No path,
request, field, header or capability changed. Limits did, and a client meets some of them as answers it
had no reason to expect before:

- *The connection.* A request's headers hold 16 KiB (431 past that), and a connection without a current node
  certificate carries 4 HTTP/2 requests at once and is answered at a pace (§2.1). Every client and relay from
  v0.5.16 on stays within all of it (§9.1).
- *New reasons for a 429,* each with `Retry-After`: too many certificates on record, on `service-cert`
  (§8.1); the owner's nodes have used up their share of the journal, on `service-cert` and `rename` (§8.1);
  too many renames of the node or of the owner's nodes, or no room for the certificates it would need
  again, on `rename` (§12.2); too many host certificates for the owner's nodes, on `ssh-host-cert` (§3.1).
- *Redirects.* The upstream client and relay follow none (§3).
- *Maps.* A map comes as changes only if the request that names one lists `map-delta` too (§5.4, §5.8). A
  peer's `client_version` is passed on only if it has the form of a build's (§5.3).
- *`key_changes`.* Only ids of the reporting node's peers count, and the coordinator logs one such line per
  node and hour (§5.3).
- *The mesh's time.* What changed is in §5.10.

**Changes in v0.5.21 in this chapter** (upstream `v0.5.20..v0.5.21`, 8 commits; README §4). No
request, field, status code, header or limit of the node API changed, and a client that follows the
v0.5.20 contract and sends the `cert_chain` it was given needs no change:

- *The mesh's time.* Upstream nodes date the messages they send one another by the coordinator's
  clock, which they read from the `Date` header its answers always had, and ask `/healthz` when no
  answer tells them (§5.10; §3, §4, §6.1). A client SHOULD do the same.
- *Certificates.* A client MUST NOT present more than four certificates, and those that lead to the
  root must have ECDSA P-256 keys (§2.2, §2.3; [01 §5.1](01-pki.md)).
- *Enrollment.* A relay's first contact is over TLS 1.3 only, as a client's was (§2.1).

**Changes in v0.5.20 in this chapter** (upstream `v0.5.19..v0.5.20`, 8 commits; README §4). No request, field, status code, header or timer
changed. The peers a node reports as left out (`key_changes`, §5.1) follow a narrower rule for a full pin store
([04 §10.2](04-netmap-and-policy.md)).

**Changes in v0.5.19 in this chapter** (upstream `v0.5.18..v0.5.19`, 112 commits; README §4). No
request, field, status code or timer of v0.5.18 went away, and a client that follows the v0.5.18
contract needs no change:

- *Maps as changes.* One new optional field in the sync request, `map_hash` (§5.1), and one new sync
  capability, `map-delta` (§5.1.1): a client names the signed map it has at hand, and the 200 may then
  carry the next map as what changed in that one, under a content type of its own (§5.6; the format
  is in §5.8). `Subspace-Sync-Caps` is now `kem-hash, report-hash, map-delta`.
- *Compressed answers.* Whole maps, gate configurations and relay configurations are gzipped for a
  caller whose `Accept-Encoding` takes gzip (§3, §5.9; the table in §4 has every endpoint).
- *KEM keys by hash.* The coordinator names keys by hash also in the first map after its own
  restart, and in one that follows a map that never arrived (§5.1.3). The `need_kem` rules a client
  that lists `kem-hash` already follows cover it; the answer to `need_kem` now comes at once (§5.4).
- *Two more words about the key exchange in `caps`,* `pq-sealed-frames` and `pq-wg-port`, passed on to
  the node's peers as `pq-resp-tag` is (§5.1.1, §5.2, §5.3).
- *Names.* A new node name that would answer for the short name of an operator's DNS record is
  refused as taken (§12.2). The account page answers for 20 names a user asks for, then for one
  every 5 minutes (§3.1; 02).
- *SSH certificates.* A refusal gives its reason only for a target the caller may open some
  connection to (§4; 09).
- *Release files* may come as a difference from the binary the node has (§4; 10 §4.4).
- *Fewer maps are built:* a commit builds only the maps it can show in (§5.4). What is sent, and when,
  is the same.

**Changes in v0.5.18 in this chapter** (upstream `v0.5.17..v0.5.18`, 65 commits; README §4). One new optional field in the sync request, `key_changes` (§5.1): the node ids of the peers the client left out of its map because their keys changed ([04 §10.2](04-netmap-and-policy.md)); the coordinator logs it and answers nothing (§5.3). One new optional field in a map's peer entry, `call_mapped_only` ([04 §8.3](04-netmap-and-policy.md)). A waiting sync is woken for every change as before, but a map is built for it only when the change can show in its node's map (§5.4): no difference in what is sent. `ssh-cert` has a second limit, per owner (§3.1; [09 §4.1](09-ssh.md)). A rename to a name another owner's node gave up less than 24 h ago is refused as taken (§12.2). The peers' maps carry a node's public endpoint only where the coordinator sees the node ([04 §6.3](04-netmap-and-policy.md)).

**Changes in v0.5.17 in this chapter** (upstream `v0.5.16..v0.5.17`, six commits; README §4). A node that holds a name reserved after it took it renews again (§7; [00 §5.2](00-overview.md)). The coordinator gives `punch2` and `pq-large-fragments` to a peer whose version `release.Since` places at or after v0.5.8, build versions included (§9). Lease ages (§6.3) are judged by `Elapsed` as [06 §7.1](06-suite-and-keyx.md) now defines it.

**Changes since v0.6.0-next in this chapter.** Up to upstream `2b5e305`, two things a node can
notice: a service-certificate name (§8) may no longer be `midway` and may be `zeropoint` (the
reserved labels of 00 §5.2), and the `sign_in_url` inside a gate configuration (§4; 11 §2.1) ends
in `/midway/authorize`. The commits after `2b5e305` add the following (*round-9*: the hardening
commits on upstream `main` after `2b5e305`, never released under a version of their own; then
*v0.5.15* and *v0.5.16*):

- *v0.5.15:* a new endpoint, **`POST /api/v1/node/rename`**: a node renames itself with its own
  certificate (at most twice in 2 hours up to v0.5.21), and renews into the new name (§12; index §4, limit
  §3.1, timeout §6.4);
- *round-9:* a new sync capability name, **`pq-resp-tag`**, which a client lists in `caps` and
  the coordinator copies into the node's entry in its peers' maps; it is not listed in
  `Subspace-Sync-Caps` and is part of what counts as a changed report (§5.1.1, §5.2, §5.3);
- *round-9:* `SSHCertRequest` has a new optional field **`requester`** (at most 64 bytes); a touch
  approval answers only for the public key and the requester it was asked for, and pending
  approvals are bounded per requester (§4; 09);
- *round-9:* **`POST /api/v1/enroll/poll` is rate limited** per client address (429 with
  `Retry-After`), and the bodies of `enroll/start` and `enroll/poll` are bounded at 16 KiB and
  4 KiB (§3, §3.1, §4; 02);
- *round-9:* a request body longer than its bound is **refused, not cut off** (still 400; §3);
- *round-9:* **connection pools** (§2.1): the node-pool connections of one owner's nodes together
  are bounded (256 by default); node-pool connections are judged again every 30 s and one whose
  certificate is no longer current is served as an anonymous connection from then on; a
  response write on a node-pool connection that makes no progress for 2 minutes closes it; an
  HTTP/1.1 request answered before its body was read has 2 s for the rest of the body to
  arrive, and if it does not the connection is closed with the answer; where a full pool
  decides who makes room, connections are also counted per allocation (an IPv4 /16, an IPv6
  /32);
- *round-9:* a new node name (enrollment, rename) can't be a top-level domain's (§12.2; 00 §5.7);
- *round-9 (client):* while an exit node is chosen, the client's own lookups of the coordinator's
  name go over its pinned sockets, and the control client is made anew when the exit routes are
  put in or taken away (§2.1, §6.5);
- *v0.5.16:* no endpoint, field or sync capability was added for punch calls (07). A node sends
  them to a peer only when the peer's **`client_version`** in the map is a release `vX.Y.Z` from
  `v0.5.16` on, so what a node reports as `client_version` (§5.1) now decides whether its peers
  call it;
- release builds report `client_version` `v0.5.16` (§5.1, §9).

No existing request or response field, status code or timer of `sync`, `renew`, `service-cert`,
`gate`, `release` or `relay/sync` changed, and no rate limit of v0.6.0-next changed.

---

## 1. Conventions

- RFC 2119 keywords are used. Each requirement names the component it binds.
- JSON encodings follow Go `encoding/json` (see [00-overview.md](00-overview.md)):
  - `[]byte` → standard base64 **with** padding (RFC 4648 §4), e.g. a 32-byte key is a
    44-character string ending in `=`.
  - `time.Time` → RFC 3339 with fractional seconds as Go marshals them: trailing zeros of
    the fraction are dropped, and the fraction is omitted entirely when zero
    (`"2026-11-20T03:04:05.123456Z"`, `"2026-11-20T03:04:05Z"`). The coordinator emits UTC
    (`Z`). Receivers MUST accept any RFC 3339 offset.
  - `netip.Addr` → `"10.96.0.1"` / `"2001:db8::1"`; the zero value marshals as `""`.
  - `netip.AddrPort` → `"192.0.2.1:51820"` / `"[2001:db8::1]:51820"`.
  - `netip.Prefix` → `"10.96.0.0/16"`; zero value `""`.
  - `omitempty` omits empty slices/strings/zero numbers/false; `omitzero` omits the zero
    value of structs such as `netip.Addr` and `time.Time`. Fields without either are
    always present; a nil slice without `omitempty` marshals as `null`.
- **Unknown JSON fields are ignored** by both sides on every endpoint in this document
  (plain `json.Unmarshal`, no `DisallowUnknownFields`) (`master/coord/nodeapi.go:86-101`,
  `client/control/control.go:284`). Implementations MUST ignore unknown fields so that
  later releases can add fields. Optional features of the sync exchange are negotiated by
  capability names (§5.1.1); unknown capability names MUST be ignored too.
- Identifiers: node, user and tranche ids are 26-character lowercase RFC 4648 base32
  strings without padding (16 random bytes) (`master/db/db.go:403-409`). Clients MUST
  treat them as opaque strings.
- Placeholder names: `control_host`, `mesh_domain`, `gate_domain`, `relay_domain` as in
  [00-overview.md](00-overview.md).

---

## 2. Transport

### 2.1 TLS and the coordinator's mesh TLS identity

The node API is served on the same HTTPS listener as the web UI, at `https://control_host/`
(default port 443), under **two server certificates chosen by TLS SNI**
(`master/cmd/master/main.go:406-467`, `master/coord/meshtls.go`, `core/api/coordtls.go:20-48,165-186`):

| SNI | Certificate | Used by |
|---|---|---|
| `master.<mesh_domain>` (case-insensitive; `api.CoordinatorServerName`) | the **mesh TLS certificate**, issued by the mesh root | enrolled nodes, relays and gate hosts: every call but enrollment and `root.pem` |
| anything else (normally `control_host`) | the publicly trusted certificate for `control_host` (ACME or operator-supplied; 01-pki.md) | browsers, enrollment (02 §3.1), `GET /api/v1/root.pem` |

Coordinator requirements:

- The coordinator MUST offer TLS 1.3 and ALPN `h2` and `http/1.1`. It accepts **TLS 1.3 only**
  (`MinVersion` TLS 1.3) (`master/cmd/master/listen.go:192-197`, `master/cmd/master/main.go:420`).
- It MUST answer a ClientHello whose SNI is `master.<mesh_domain>` with a certificate that
  chains to the mesh root and has DNS SAN `master.<mesh_domain>` and EKU `serverAuth`. Upstream
  issues it directly from the root (chain sent: `[leaf]` only; the root is the client's anchor):
  ECDSA P-256 key generated in memory and never stored, subject `CN=<name>, O=subspace`,
  KeyUsage digitalSignature, validity `now − 5 min` to `min(now + 30 days, root NotAfter)`
  (`master/ca/ca.go:511-545`). It is issued before the listener opens (`master serve`
  refuses to start if that fails) and re-issued by the hourly maintenance job when 10 days
  (a third of its lifetime) or less remain (`master/coord/meshtls.go:33-54`); a restart
  always issues a new one (13 §13.8).
- The mesh name is `"master." + mesh_domain` (any trailing dot of `mesh_domain` removed;
  `api.CoordinatorLabel = "master"`, `core/api/coordtls.go:33-39`). `master` is a reserved
  label (`core/validate/validate.go:18`), so no node, tranche or service can take that name.
- Both names reach the same handlers; client-certificate rules (§2.2) are identical.
- **`master serve -node-api-mesh-only`** (default off; upstream's deployment script installs
  the coordinator without it, `deploy/next/install-master.sh:200`):
  every request whose path starts with `/api/v1/node/` or equals `/api/v1/relay/sync` and that
  did not arrive with the mesh SNI is answered **421 Misdirected Request**,
  `Content-Type: application/json`, body
  `{"error":"the node API is served only under the mesh certificate (master.<mesh_domain>); update this client"}`
  and a newline, before any other processing (`master/coord/meshtls.go:87-109`). Enrollment and
  `GET /api/v1/root.pem` are never restricted. A client built to this contract always sends the
  mesh SNI and never sees it.
- **Connection pools** (`master/cmd/master/listen.go:199-358`,
  `core/ratelimit/conn.go:15-101,123-138,253-286,334-379,415-616,638-700,760-1040,1042-1126,1187-1287`,
  `core/ratelimit/stall.go:59-190`, `master/coord/renew.go:97-126`; flags at
  `master/cmd/master/main.go:291-294,395-396`). The HTTPS listener (and the port-80 listener)
  keeps three pools of TCP connections. Every connection starts **pending** (accepted, first
  request still to come); at its first request it is classified. It goes to the **node
  pool** only if its TLS handshake ended with a client certificate that is, at that moment, the
  **current** certificate of a node still on record (standing *current*, §2.3 step 3: not
  expired, not retired, not renew-only, node not deleted; `ConnNode`) and there is room for it
  (pool total, per client address, at most **8** node-pool connections per node, wherever
  they come from, and at most **256** for all the nodes of one owner together). Every other
  connection (browsers, clients that enroll, a node presenting a renew-only or unknown
  certificate, a node over its 8, an owner's nodes over their share) is **anonymous**. A
  presented certificate that does not verify has already failed the handshake (§2.2), and each
  call is still judged by `nodeAuth` (§2.3); the pool decides only how long the connection may
  live.

  | Pool | Total (flag, default) | Per client address (flag, default) | Expiry |
  |---|---|---|---|
  | node | `-max-conns` **1024** | `-max-conns-per-client` **64**; at most 8 per node; at most `max(total/4, min(total, 200))` (**256**) per owner | none but the server's `IdleTimeout` (2 min); never displaced; closed as soon as one write of a response to it has made no progress for **2 min**; judged again every **30 s** (below) |
  | anonymous | `-max-anon-conns` **1024** | `-max-anon-conns-per-client` **8** | closed after **15 s** without a request, at its **first idle moment after 60 s**, after **5 min** whatever it is doing, and as soon as one write of a response to it has made no progress for **15 s** (the client takes none of it; a request that waits before it answers, a long-poll, is not timed while it waits) |
  | pending | a quarter of the anonymous total, at least 16 (**256**) | the larger of the two per-client limits (**64**) | closed when no first request came within **15 s** |

  - "Per client address" counts an IPv4 address or an IPv6 /64; an IPv6 /56 gets twice as many,
    an IPv6 /48 or an IPv4 /24 four times. A 6to4 (`2002::/16`) or NAT64 (`64:ff9b::/96`)
    address counts as the IPv4 address it carries (`core/ratelimit/ratelimit.go:99-134,163-178`).
    An **allocation** (an IPv4 /16 or an IPv6 /32, `WideKey`,
    `core/ratelimit/ratelimit.go:138-153`) has no limit of its own; it counts only where a full
    pool decides who makes room (below).
  - **Per owner** (`nodePerOwner`, `master/cmd/master/listen.go:239-247`): the node-pool
    connections of all nodes of one owner together are at most a quarter of the node total, and
    at least two for each of the 100 nodes a user may own (`model.MaxNodesPerUser`) as far as
    the pool goes: `max(total/4, min(total, 200))`, **256** with the default total. The owner
    is the node's owner on record when the connection is classified. One over is served as an
    anonymous connection.
  - **The node pool is judged again every 30 s** (`nodeRecheck`; `RecheckNodes`). A
    connection keeps its place only while the certificate its handshake presented is still the
    *current* certificate of the same node (§2.3 step 3). One whose node was deleted, or whose
    certificate has been retired (a rename, transfer or demotion), superseded past its overlap
    (§2.3 step 5) or has run out, leaves the node pool within that time and is served as an
    **anonymous** connection from then on, under the limits and expiry of one, with its age
    counted from that moment; it is closed if the anonymous pool has no room for it. It is not
    closed outright, because the renewal that replaces a retired certificate may be in progress
    on it. A node whose owner changed is counted under the new owner. Every request on the
    connection is still judged by `nodeAuth` where it is served; the recheck is about the place
    only.
  - **Writes on node-pool connections are timed too** (`nodeWriteStall`): one write of a
    response (at most 32 KiB at a time) that makes no progress for **2 min** closes the
    connection. A node waiting in a long-poll is not writing and is not affected.
  - **An HTTP/1.1 request answered before its body was read to its end** (a refusal, a rate
    limit, an unknown path) has **2 s** (`anonBodyWait`) for the rest of the body to arrive, and
    at most 256 KiB of it is read; a body that does not come in that time, or is longer, has the
    answer sent with `Connection: close` and the connection closed. No time is given to a body
    whose read failed in the handler (its 15 s deadline passed, §3), to one sent with
    `Expect: 100-continue` that was never asked for, or when the handler asked for the
    connection to be closed. This holds for every connection of the HTTPS listener, whatever
    its pool. HTTP/2 requests are not affected (the stream is reset).
  - **New connections are rate limited** per client address: a burst of
    `max(64, -max-conns-per-client)`, then one every 125 ms (8 a second); four times that per
    /24 or /48. A connection over the rate is closed as soon as it is accepted, before the TLS
    handshake, and displaces nobody.
  - A full **anonymous** pool makes room instead of refusing: the newcomer replaces the
    longest-idle connection; if none is idle, the oldest active one past 60 s of age; failing
    that, the oldest connection of the allocation (IPv4 /16, IPv6 /32), and in it of the
    network (/24 or /48 first, then narrower), that holds the most anonymous connections, if the
    newcomer's own allocation (or, inside the same allocation, its own network) would hold fewer
    even with it counted. When it is a client's own limit that is reached, only that client's
    connections are candidates.
  - A full **pending** pool makes room from the allocation (IPv4 /16, IPv6 /32) holding the
    most pending slots, in it from the network (widest prefix first) holding the most, and
    within one address from a connection that has sent nothing yet, then the oldest. The
    newcomer's allocation must hold fewer pending slots than the one that gives way, even with
    the newcomer counted; inside one allocation the same holds for the network. Between two
    allocations that hold as many, and then between two networks that do, the one that has
    lately opened more pending connections that held their slot gives way (a count per
    allocation and one per network, each halving every 10 minutes; a connection that makes its
    first request is taken back off the counts by the share of 2 s it did not spend pending;
    65 536 allocations and 262 144 networks are remembered); on a full tie the newcomer is
    refused. A pending connection older than 5 s gives way to anyone.
  - A quarter of the pending pool (**64** by default) is kept for addresses that hold a
    node-pool connection or held one within the last hour; other connections can't take those
    slots. An address counts for this for the last 4 addresses of each node, and one owner's
    nodes together keep at most `max(16, min(number of its nodes, 32))` such addresses. The list
    is saved in `node-addrs.json` in the data directory and read back at start.
  - The listener uses a 60 s TCP keep-alive. A full
    pool is logged once a minute as `connection pool full`.

  A client MUST treat a connection that is closed on arrival, or closed between requests, like
  any other network error, and MUST retry on a new connection (§6.1). A node SHOULD present its
  client certificate in the handshake on every connection (as every upstream node does) and use
  one connection for all its calls (HTTP/2): every node behind one public address needs a slot of
  that address's 64, a node never needs more than 8, and all the nodes of one owner share 256.
  A node whose certificate is renew-only
  (§2.3) is served on an anonymous connection: its `renew` call is short and fits, and the new
  control client it then makes with the renewed certificate (§7.1) lands in the node pool.
  A client MUST open new connections with the renewed certificate after every renewal and MUST
  NOT go on using one whose handshake presented the certificate before it: once that
  certificate is no longer current (one minute after the new one is first used, §2.3 step 5;
  at once after a rename, transfer or demotion), calls on the old connection are answered 409
  and, within 30 s, the connection is an anonymous one and is closed as such (at its first
  idle moment after 60 s, after 15 s idle, after 5 min at the latest). A node MUST read the
  answers it asked for: a node-pool connection on which a response makes no progress for 2 min
  is closed.
  Anonymous calls (enrollment, `root.pem`) MUST NOT rely on a connection staying open for more
  than 15 s idle or 5 min in all, and MUST read their responses promptly; an enrollment poll
  (02) is a short request on a fresh or reused connection.
- **What one connection may carry (changed in v0.5.22;** `master/cmd/master/listen.go:23-58,81-145`,
  `core/ratelimit/conn.go:1128-1141`**).** Two limits depend on the certificate shown in the handshake. The
  first column is for a node's *current* certificate (§2.3 step 3); the second for every other connection:
  none shown (enrollment, browsers), or one that is good for renewing only. It is settled once, when the
  handshake ends, and stays as it is for the life of the connection, whatever pool that is in later.

  | | current node certificate | any other | up to v0.5.21 | a client that goes over it |
  |---|---|---|---|---|
  | requests open at once on one HTTP/2 connection (`SETTINGS_MAX_CONCURRENT_STREAMS`) | **32** | **4** | 32 | has that request's stream reset, with `PROTOCOL_ERROR`, or `REFUSED_STREAM` if it had not acknowledged the settings yet. The request was not looked at; the others go on |
  | request body sent ahead of its reader (HTTP/2 window, of a stream and of the connection) | 1 MiB | **64 KiB** | 1 MiB | has that request's stream reset, with `FLOW_CONTROL_ERROR`; the others go on. A sender that keeps to the windows waits for `WINDOW_UPDATE` and can send every body this API takes |
  | an HTTP/2 frame's payload (`SETTINGS_MAX_FRAME_SIZE`) | **16 384 bytes** | **16 384 bytes** | 1 MiB | has the connection closed with `FRAME_SIZE_ERROR` |
  | a request's headers, all of them together | **16 KiB** | **16 KiB** | 64 KiB | gets **431** (below) |

  - **The 431** comes from the HTTP server, before any route, certificate or limit is looked at. It is no JSON
    and has none of the headers of §3. Over HTTP/1.1 it is `HTTP/1.1 431 Request Header Fields Too Large` with
    `Content-Type: text/plain; charset=utf-8` and `Connection: close`, that text as its body, and the
    connection is closed (the request line counts too; upstream's library gives 4 KiB of slack). More than **224**
    header fields get it too, however short, and so do more than 224 names in `Trailer` (since v0.6.0;
    `master/cmd/master/listen.go:40-47,78-83`; 500 before, the library's own bound). Over HTTP/2 the
    limit is announced as `SETTINGS_MAX_HEADER_LIST_SIZE` = **16 704**, counted as RFC 9113 does (name, value and
    32 bytes for each field); the 431 has a short HTML body and the connection stays, but if more of the same
    header block follows once the limit is passed, the connection is closed with `PROTOCOL_ERROR`. One name or value
    that is longer than 16 704 bytes by itself gets no 431: the connection is closed with `COMPRESSION_ERROR`.
    A library that reads the announced limit may refuse to send such a request at all, as Go's does.
  - **Client.** An HTTP/2 client MUST keep to the settings and windows the coordinator announces and MUST NOT count
    on 32 requests at once on a connection without a current node certificate: a further request waits for one
    to end, or goes over another connection (within that pool's 8 per address). A request whose stream was reset for
    this limit MAY be sent again once another has been answered. Most HTTP/2 libraries do all of it by themselves. A
    client MUST keep the headers of every request, with what its library adds, under **16 KiB** and 224 fields;
    upstream's have well under 1 KiB in about ten. It MUST take a 431 as final for that request: the same one gets the same answer.
  - **How requests are counted (changed in v0.6.0;** `handedConn`, `master/cmd/master/h2conn.go:18-237`**).** Up to
    v0.5.22 a request that the client had reset made room for the next at once, while its handler went on. Now a
    request counts until its handler is done **and** its stream has ended, whether or not the client still waits, and
    the coordinator does not read the next `HEADERS` frame, nor anything behind it on that connection, before there is
    room. The room is 32 for a connection in the node pool and 4 for every other; so one that shows a current
    certificate and found no place in the node pool is told 32 and has room for 4. Three details:
    a request beyond the number the client was *told* waits 50 ms for one of the others to end and is then refused as in the
    table; requests that the HTTP server refuses by itself (a 431, say) count until the connection has none open, and
    if they are what is in the way for 2 s, the connection is closed; and a connection without a request for 2 min
    is ended with `GOAWAY`. A client that waits for its answers notices none of it. One that gives requests up and
    sends others in their place MUST be ready for those to wait: on a connection without a current certificate, 4
    abandoned calls hold up the fifth until the coordinator is done with one of them.
- **The pace of requests without a node certificate (new in v0.5.22;** `paced`,
  `master/cmd/master/listen.go:300-330`, `core/ratelimit/stall.go:29-34`**).** Every request that comes on an
  *anonymous* connection, whatever its path and method, counts for its client address: **100** at once, then one per
  **50 ms** (20 a second); an IPv6 /56 has twice that, an IPv6 /48 or an IPv4 /24 four times, and a request needs
  room in each. One that comes faster gets the **same answer, 500 ms later**: the wait is before the handler
  and before the body is read. None is refused for it, there is no status and no header that says so, and no
  `Retry-After`. Connections in the node pool are not counted. A client needs to do nothing about it. It SHOULD
  leave room for the half second in the timeouts of the calls it makes without a current certificate
  (enrollment, `root.pem`, a renewal with a renew-only one). Since v0.6.0 a request whose client is gone when the
  wait is over is not handled at all (`master/cmd/master/listen.go:323-325`), and `OPTIONS *` counts like any other.
- **The pace of bytes without a node certificate (new in v0.6.0;** `anonRead`, `master/cmd/master/listen.go:221-233`,
  `core/ratelimit/conn.go:89-100`**).** What *anonymous* connections send is read, per client address (an IPv4 address
  or an IPv6 /64), **16 KiB** at once and then **1 KiB every 250 ms** (4 KiB a second), TLS's own bytes included; an
  IPv6 /56 has twice that, an IPv6 /48 or an IPv4 /24 four times. While no more than an eighth of the anonymous pool is
  in use, all of them have four times as much. Past it, 2 KiB of each connection are read every 500 ms, so nothing
  stops altogether and nothing is refused: a request takes longer to arrive, and its body still has to be there within
  its 15 s. Connections that have made no request yet, and those in the node pool, are not paced. An enrollment is a few KiB
  in all and never meets it; many devices that enroll at once behind one address may.

Client requirements:

- **Enrolled** (all endpoints except enrollment and `root.pem`): a node or relay MUST dial
  `control_host` (the `server` URL it enrolled with), send SNI `master.<mesh_domain>`, and
  verify the server certificate **only** against the mesh root it pinned at enrollment (02 §4.3)
  — never against the system roots or the `--ca` file. `mesh_domain` is taken from the pinned
  root's single permitted DNS name constraint; a root without exactly one fails with
  `api: pinned root is not a subspace root CA (no single permitted mesh domain)`
  (`core/api/coordtls.go:41-48,165-186`, `client/control/control.go:125-136`,
  `relay/coordclient/coordclient.go:85-96`). `ForceAttemptHTTP2: true`
  (`client/control/control.go:145`). The pinned configuration has TLS MinVersion **1.3**, so
  that the node certificate (which names the node, its owner and its tranche) is never sent in
  clear (`core/api/coordtls.go:182-185`). A client MUST NOT present its node certificate over
  TLS 1.2.
- **Enrollment** and `root.pem`: as 02 §3.1 (system roots plus optional `--ca`, SNI
  `control_host`; `client/control/control.go:106-123`; the first-contact configuration has
  MinVersion TLS 1.3 in the client and, since v0.5.21, in the relay,
  `relay/coordclient/coordclient.go:60-83`; the coordinator accepts nothing else).
- **No redirects, no slash at the end of the URL (v0.5.22).** §3.
- **Exit nodes.** While the client sends its internet traffic through an exit node (04 §12.7,
  05 §12), its routes send every IPv4 address into the mesh interface. Its connections to the
  coordinator MUST NOT follow them: the upstream client pins every socket it opens to the
  coordinator (and to relays, and its WireGuard and PQ sockets) to the physical interface that
  has the default route (`IP_BOUND_IF` on macOS, `SO_BINDTODEVICE` on Linux; the dialer's
  `Control: bypass.Control`, `client/control/control.go:143`, `client/bypass/bypass.go:1-10`),
  and makes a new control client whenever the exit routes are put in or taken away or the
  network changes (§6.5). While its sockets are pinned, the upstream client also resolves the
  coordinator's name (and the relays') itself instead of through the machine's resolver, which
  may by then lead into the tunnel (`bypass.DialContext`, `client/control/control.go:146`,
  `client/bypass/lookup.go:17-64,135-171`, `client/daemon/exit.go:390-407`): it asks the
  system's own upstream resolvers and then the map's fallback resolvers (`dns_upstreams`, those
  it took into use; at most 8 resolvers in
  all, in that order, 3 s each; an A and an AAAA question over UDP from a pinned socket, IPv4
  answers first), takes the first resolver's answer that has an address, dials the addresses in
  turn, and falls back to the machine's resolver only if none answered. A host that is an IP
  literal is dialed as it is. Informative; any client that routes all traffic into the mesh
  needs some way to reach the coordinator's name and address outside it.
- **Map authenticity does not rest on TLS.** Every network map is signed with the coordinator's
  sx1 identity key that the node pinned at enrollment (§5.6). The control host's name may
  change without re-enrollment as long as the old URL still reaches the coordinator; its public
  TLS certificate does not matter to enrolled nodes.

### 2.2 Client certificates (mTLS)

- The coordinator's TLS config MUST request, and not require, a client certificate, naming the
  **mesh root CA** as the only acceptable issuer: the server sends a CertificateRequest listing
  the root's subject, accepts connections without a client certificate (browsers, enrollment),
  and **verifies any certificate that is presented** during the handshake. Upstream does this
  with `ClientAuth = RequestClientCert` and its own `VerifyPeerCertificate`, which applies the
  chain check of §2.3 step 2, **including the renewal grace for an expired leaf**
  (`master/coord/renew.go:68-95,127-145`). (Go's own "verify if given" would refuse every
  expired certificate in the handshake, before the renewal that could replace it is heard.)
- A node MUST present its node identity certificate chain `[leaf, tranche intermediate]`
  (exactly the `cert_chain` it received from enrollment or renewal) with its ECDSA P-256
  identity key (`client/daemon/sync.go:96-117`). The intermediate MUST be sent; the
  server only holds the root. A node MUST NOT present more than **4** certificates, its own included
  (new in v0.5.21; `core/api/peerchain.go:14-30`; `cert_chain` has two): the coordinator, like a
  relay, refuses a longer chain, whatever is in it ([01 §5.1](01-pki.md)). The same client
  certificate is presented under either SNI
  (§2.1).
- **Interop note:** because verification happens in the TLS handshake, a presented
  certificate that is not yet valid, not chained to the root, sent with more than three others,
  lacks the `clientAuth` EKU, or
  expired more than **30 days** ago makes the **handshake fail** (TLS alert, no HTTP response)
  rather than produce a 401. A certificate that expired at most 30 days ago
  (`model.RenewGrace`, `core/model/model.go:472-475`) and verified a second before its own
  `NotAfter` passes the handshake; whether it is then good for anything is decided per request
  (§2.3).
- Enrollment endpoints and `GET /api/v1/root.pem` are called *without* a client
  certificate (the upstream client uses a separate, unpinned `control.Client` with no
  certificate for enrollment, `client/daemon/daemon.go:1309`).

### 2.3 Node authentication (`nodeAuth`)

Every endpoint marked "node" in §4 runs this check before its handler
(`master/coord/renew.go:220-272`). The rules exist so that none of four ordinary events locks
a node out: a renewal whose answer was lost, a week switched off, a coordinator restored from a
backup, and a request sent with the old certificate just as the new one is issued. The
coordinator MUST implement:

1. If the request carries no peer certificate → **401** `{"error":"node certificate required"}`.
2. Verify `PeerCertificates[0]` against the root pool with those of `PeerCertificates[1:]` that have
   an ECDSA P-256 key as intermediates (at most four certificates in all; v0.5.21), at the
   coordinator's current time, requiring EKU `clientAuth`; then parse
   the node identity from the subject (Organization exactly `["subspace node"]`,
   `serialNumber` = node id, OU `owner=<user id>`, OU `tranche=<tranche id>`; all three
   non-empty) (`master/ca/ca.go:591-597`, `core/api/api.go:729-745`). If that fails and the
   leaf's `NotAfter` is in the past by at most 30 days (`RenewGrace`), verify again as of
   `NotAfter − 1 s` (the intermediate may have ended too by now); if that succeeds the
   certificate counts as **expired** (`master/coord/renew.go:127-145`). Any other failure →
   **401** `{"error":"node certificate not valid"}` (in practice the handshake has already
   failed, §2.2).
3. Look the node up by the subject's node id and judge the certificate's **standing** against
   the node's record (`master/coord/renew.go:165-192`; the record's fields are in
   13 §13.2.8). With `serial` = the leaf serial
   as lowercase hex without leading zeros (Go `big.Int.Text(16)`) and *retired* = `serial` is in
   the node's `revoked_certs`:

   | Certificate | Standing |
   |---|---|
   | `serial` = `node_cert_serial` (the one issued last), not expired, not retired | **current** |
   | `serial` = `node_cert_serial`, expired (step 2) or retired | **renew-only** |
   | `serial` = `prev_cert_serial` (the one the last renewal was asked with), not expired, not retired, and now < `prev_cert_until` | **current** |
   | `serial` = `prev_cert_serial` otherwise (up to 30 days after it expired; then the record forgets it) | **renew-only** |
   | any other serial in the node's `node_certs` (unexpired node certificates issued to it), not expired | **renew-only** |
   | not on record, but *adoptable*: the store was restored from a backup at most 7 days ago, the leaf's `NotAfter` is later than the recorded `node_cert_not_after`, its `owner=` and `tranche=` equal the node's, and its single DNS SAN is the node's current FQDN (`master/coord/renew.go:199-218`) | **renew-only** (the renewal adopts it, §7 step 4) |
   | anything else, or no such node | **refused** |

   - refused → **401** `{"error":"node certificate revoked or node deleted"}`;
   - renew-only on any endpoint but `POST /api/v1/node/renew` → **409**
     `{"error":"this node certificate is expired or superseded; renew the node certificate"}`;
   - renew-only on `renew`, and current on every endpoint → authenticated.

   (The coordinator does not consult `revoked_serials` (01 §7) as such: the standing above
   covers it.)
4. Compute **strict** := the stored node's `owner_user_id` equals the certificate's `owner=`
   **and** its `tranche_id` equals the certificate's `tranche=`. Strict is false after an admin
   transfers the node to another owner or demotes it to another tranche. (The `master` admin
   commands retire the node's certificates when they make such a change, and when they rename
   the node (13 §13.6.4), so the node's certificate is renew-only from that moment and every
   call but `renew` gets the 409 of step 3 before any strictness check. A rename by the node
   itself (§12) or by its owner on the account page (02) retires them in the same way.)
5. **First use of a renewed certificate.** When the caller is authenticated with
   `node_cert_serial`, a `prev_cert_serial` is on record and `prev_cert_until` is more than
   1 minute (`renewOverlap`) away, the coordinator sets `prev_cert_until = now + 1 min` in a
   commit of its own (audit action `node.renew.used`, actor as in §7 step 4) before running the
   handler (`master/coord/renew.go:252-269,285-304`). So the certificate a renewal was asked
   with keeps authenticating **every** call until the new one is first used and one minute
   longer (for requests already on their way), or until it expires, whichever is first.

What the rules mean for a client (normative for clients):

- **401 is final for that certificate**: the node was deleted, or the certificate is not on
  record for it. A client MUST fail closed (§6.1).
- **409 on any call means "renew, then repeat the call"** (the certificate is good for renewing
  only: expired, superseded by one already in use, or retired because the node's owner, tranche
  or name changed). A client MUST answer a 409 from any node endpoint by calling `renew` (§7)
  and then repeat the call; the upstream client does it for every call
  (`client/daemon/sync.go:590-618`).
- A renewal may be repeated with the same certificate; it returns the same new certificate
  (§7 step 2).

`nodeAuth` does **not** look at node status, owner status or key expiry. Those are
checked per endpoint (§4). The per-node rate limits of §3.1 run right after `nodeAuth`, before
any of the endpoint's own checks.

Node status effects ("active" means `policy.Snapshot.Active`: node status `active`, owner
exists with status `active`, and coordinator time strictly before `key_expires_at`;
`core/policy/policy.go:167-173,196-200`):

| Caller state | sync | renew | service-cert | ssh-cert / ssh-host-cert / gate | release, release files |
|---|---|---|---|---|---|
| active, strict, current certificate | 200 full map / 204 | 200 when due, else **429** (§7) | 200 | per 09/11 | per 10 |
| not active (quarantined, disabled, owner suspended, key expired), strict, current certificate | 200 **quarantined map** / 204 | 429 when not due, else 403 | 403 | 403 | allowed (per 10) |
| not strict (transferred/demoted), current certificate (only if the change was made without retiring the certificates; never by the `master` admin commands) | **409** | 200 if active, else 403 (never "not due") | 409 | 409 | allowed |
| renew-only certificate (expired ≤ 30 days, superseded, retired by transfer, demotion or rename, adoptable after a restore) | **409** | 200 if active (the earlier answer again where §7 step 2 applies), else 403; never "not due" | 409 | 409 | **409** |
| relay-tranche node | **403** | as the rows above | 403 | per 09/11 | allowed |
| deleted, or a certificate not on record for the node | 401 | 401 | 401 | 401 | 401 |

`rename` (§12) follows the `service-cert` column, except that a relay-tranche caller and a
gate-tranche caller both get 403: 200 for an active, strict caller with a current certificate
(of a tranche that is neither); 403 when not active; 409 when not strict or with a renew-only
certificate; 401 as in the last row.

Any endpoint can additionally answer **429** when the node's bucket for it is empty (§3.1),
whatever its state (except the 401 and 409 cases that `nodeAuth` answers first).

---

## 3. Common request/response handling

- **Methods and routing.** Routes are registered with Go 1.22+ `http.ServeMux` method
  patterns (`master/coord/nodeapi.go:31-50`). A request to a known path with the wrong
  method gets **405** with an `Allow` header and the plain-text body
  `Method Not Allowed`; an unknown path gets **404** with plain-text
  `404 page not found`. These bodies are not JSON. (Since v0.5.22 each route is registered in one table with
  the kind of caller it is for, `master/routes/routes.go`; which routes there are and who may call them is
  as before, §4.)
- **Redirects.** The coordinator sends none on this API. A path that isn't clean, such as one that begins with
  two slashes, is no path of this API: the HTTP server answers it with a redirect to the clean one. **Since v0.5.22
  the upstream client and relay follow no redirect**: a 3xx is taken for the answer it is, which is an error with
  that status (`client/control/control.go:149-160`, `relay/coordclient/coordclient.go:114-123`). It holds for
  enrollment, for every call, for release files and for `HEAD /healthz`, where the `Date` that counts is that of
  the redirect itself, the answer of the host that was asked. Both drop slashes at the end of the configured
  server URL before they add a path. A client or a relay SHOULD do both; it MUST NOT send its certificate, a report or a
  token to a host that only a redirect named. A coordinator MUST NOT rely on a redirect being followed.
- **Request headers** are held to 16 KiB in all; what is answered past that is in §2.1.
- **Request bodies.** The coordinator reads at most `MaxRequestBody` = 1 048 576 bytes
  (1 MiB) of the body (`core/api/api.go:49`, `master/coord/nodeapi.go:70-108`,
  `core/ratelimit/body.go:13-55`). A longer body is **refused, not cut off at the bound**: the
  read fails once more than that many bytes have come (Go `http.MaxBytesReader`), nothing of
  the body is parsed, and the answer is 400 `malformed request`. (Up to `2b5e305` the body
  was cut off at 1 MiB and the cut text then failed JSON parsing; the status was 400 then
  too.) The two calls anyone can make have bounds near their size instead: **16 384 bytes**
  for `enroll/start` and **4 096 bytes** for `enroll/poll` (`enrollStartBody`,
  `enrollPollBody`; 02). An empty body also fails
  parsing → 400 on endpoints that read a body (`gate` accepts an empty body, §4). `Content-Type`
  is not checked; clients SHOULD send `Content-Type: application/json` (the upstream client
  does, `client/control/control.go:260`). The whole body MUST arrive within **15 s** of the
  handler starting to read it (`bodyReadTimeout`); a body that stalls fails the read → 400
  `malformed request`. Endpoints that do not read
  a body (`renew`, `release`, release files) are not affected. What is left unread of an
  HTTP/1.1 body when the answer is ready has 2 s to arrive (§2.1).
- **Success bodies** are a single JSON value followed by a newline (Go
  `json.Encoder.Encode`), `Content-Type: application/json`
  (`master/coord/nodeapi.go:52-56`). Since v0.5.19 there are two exceptions, each only for a caller
  that asked for it: a map that comes as what changed in the one the request named is not JSON and
  has a content type of its own (§5.6, §5.8); and a large answer of `sync`, `gate` or `relay/sync`
  comes with `Content-Encoding: gzip` to a request whose `Accept-Encoding` takes gzip (§5.9; §4 has
  the list). The JSON inside a gzipped answer has no newline after it: a client MUST NOT need one.
- **Compressed answers and the client's HTTP library (v0.5.19).** An answer is compressed only if the
  request said `Accept-Encoding: gzip`. A client whose HTTP library does not undo gzip by itself
  MUST either not send that header or decode the body before anything else reads it. (Many libraries
  undo gzip only when they added the header themselves, and hand on the compressed bytes when the
  program set it: Go's is one. A client that relies on its library MUST then not set the header.)
  Whoever undoes it, the client's limit on the size of an answer (below) MUST count the **decoded**
  bytes: a small body can decode to a very large one. A client that sends no `Accept-Encoding: gzip`
  gets every answer of this API plain, and loses nothing but bytes.

  Upstream sets no `Accept-Encoding` on these calls. Go's HTTP transport then adds
  `Accept-Encoding: gzip` to each request itself, undoes the encoding and takes the header off the
  answer, so the rest of the client never sees that an answer was compressed; its size limit reads
  the decoded stream (`client/control/control.go:138-151,251-274`). Clients and relays of every
  earlier version do the same, and are sent compressed answers by a v0.6.0 coordinator.
- **Error bodies** (every non-2xx produced by the node API itself) are
  `Content-Type: application/json` with

  | JSON | Type | Required | Meaning |
  |---|---|---|---|
  | `error` | string | yes | human-readable message; not a stable machine code |

  (`core/api/api.go:703-706`, `master/coord/nodeapi.go:58-60`). Clients MUST branch on the
  HTTP status, not on the message text.
- **Headers on every response** (added by the web layer, `master/web/web.go:275-288`):
  `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store`, `Cross-Origin-Opener-Policy: same-origin`,
  `Permissions-Policy`, and `Strict-Transport-Security: max-age=63072000` when the origin
  is HTTPS — except the 421 of `-node-api-mesh-only` (§2.1), which is written outside the web
  layer. Informative for clients. Answers to `sync` also carry `Subspace-Sync-Caps` (§5.1.1).
- **`Date`.** Every answer carries the coordinator's time in `Date`, as Go's HTTP server sets it.
  Since v0.5.21 upstream clients go by it for the messages between nodes: a coordinator MUST send it
  and keep its clock right, and a client SHOULD read it (§5.10).
- **Server timeouts:** `ReadHeaderTimeout` 10 s, `IdleTimeout` 2 min; no read/write
  timeout (long-polls hold the response open; bodies have the 15 s deadline above)
  (`master/cmd/master/listen.go:81-84`).
- **Rate limiting:** see §3.1. **Every** node endpoint is rate limited per node. Clients MUST
  still follow the backoff in §6.
- **Response size limits on the client:** the upstream client reads at most **64 MiB**
  (67 108 864 bytes) of any answer it reads whole (`maxAnswer`, `client/control/control.go:60-64`) and
  1 MiB for `ssh-cert` (`client/control/control.go:602`), counted after gzip is undone. An answer one
  byte longer fails with `control: the coordinator's answer is larger than 64 MiB` instead of being
  cut off and failing to parse (`client/control/control.go:205-220`). For a map that comes as changes
  the same 64 MiB also bound the payload that is made of them (`client/control/control.go:398`).
  With the sx1 KEM keys (1701 bytes, 2268
  base64 characters) a peer that carries its key in full is about 3 kB of map JSON, and the map
  JSON is base64-encoded once more inside `SignedNetMap` (§5.6), so about 4 kB of response per
  peer before compression. A client MUST read a map answer of the size its mesh produces (upstream:
  up to 64 MiB, some 16 000 peers). The relay reads at most **4 MiB** of an answer; since v0.5.22 a longer one
  is an error of its own, of which nothing is used, instead of an answer cut off at that size
  (`relay/coordclient/coordclient.go:125-145,170-173`; 08).

### 3.1 Per-node rate limits

Every node call is rate limited **per node id** (the certificate's `serialNumber`), with an
in-memory token bucket per (class, node) (`master/coord/limits.go:21-133,318-419`,
`master/coord/nodeapi.go:37-49,182-189`, `core/ratelimit/ratelimit.go:18-97`). A bucket starts
full (`burst` tokens), refills continuously at one token per `every`, and each call takes one
token:

| Endpoint | Class | Burst | Refill: one token every |
|---|---|---|---|
| `POST /api/v1/node/renew` | renew | 3 | 1 h |
| `POST /api/v1/node/ssh-host-cert` | host cert | 10 | 10 min |
| `POST /api/v1/node/ssh-host-cert`, per **owner** of the calling node, counted only when a certificate is about to be issued (**new in v0.5.22**; 09) | host cert, owner | 1000 | 1 min |
| `POST /api/v1/node/service-cert` | service cert | 10 | 5 min |
| `POST /api/v1/node/ssh-cert` | SSH cert | 30 | 2 s |
| `POST /api/v1/node/ssh-cert`, per **owner** of the calling node, counted only when a certificate is about to be issued (new in v0.5.18; 09 §4.1) | SSH cert, owner | 1000 | 2 s |
| `POST /api/v1/enroll/start` (per client address and network, 02 §3.6) | enroll start (tiered) | 10 (a new address starts with 3) | 20 s; a /56 twice, a /48 or IPv4 /24 four times the burst, start and rate |
| `POST /api/v1/enroll/poll` (per client address and network; before the body is read; 02) | enroll poll (tiered) | 40 (a new address starts with 20) | 125 ms; a /56 twice, a /48 or IPv4 /24 four times the burst, start and rate |
| `POST /api/v1/node/rename`: the node's calls, whatever is answered (§12.2 step 2) | rename | 2 | 2 h |
| renames of one node that go through, by `POST /api/v1/node/rename` and on its owner's account page together (**new in v0.5.22**; §12.2 step 5.9) | renamed | 2 | 24 h |
| the same for all nodes of one **owner** together (**new in v0.5.22**) | renamed, owner | 120 | 2 h |
| `POST /api/v1/relay/sync` | relay sync | 30 | 2 s |
| `POST /api/v1/node/sync` (requests) | sync | 100 | 2 s |
| `POST /api/v1/node/gate` | gate config | 20 | 5 s |
| `POST /api/v1/node/release` | release | 10 | 1 min |
| `GET /api/v1/node/release/…` (each request, range requests included) | release file | 6 | 30 min |

- A refused call gets **429** with header `Retry-After: <ceil(seconds until the next token)>`
  and `{"error":"too many requests; try again in <n>s"}`; the endpoint's own checks (including
  409 for a non-strict caller) are not reached.
- The token is taken even if the call then fails for another reason (403, 409, 400, a 429 "not
  due" renewal, a 428 touch request, a 428 "report needed" sync). The rows per owner and the row for renames
  that go through are looked at later, where the other checks have passed, and count nothing that is refused before.
- (v0.6.0) **Release files have a row per owner too:** all nodes of one owner together get **200** whole files, then
  one every **10 min**; past that **429** like the others (`limitReleaseFileOwner`, `master/coord/limits.go:106-111`,
  `master/coord/release.go:434-446`). A request for a range counts as one for the whole file; one that is answered with
  a delta does not count. The row per node in the table above is asked first, and does count those.
- (v0.6.0) A sync with a report of more than 64 KiB, or of a length it doesn't state, gets 429 with `Retry-After: 1`
  while another such report of the same node is being read (§5.3).
- (v0.5.22) Two bounds that are no buckets answer 429 with `Retry-After` too: how many unexpired certificates are
  on record, and how much an owner's nodes may add to the coordinator's journal in a day (§8.1).
- At most 20 000 keys per class are tracked; the least recently used is forgotten (which only
  loosens its limit). All buckets are lost on a coordinator restart.
- (v0.5.19) The account page, which is not part of this API, has one more limit: the names a user
  asks for there in order to rename a node, 20 at once and then one per 5 minutes, per user, free
  names counted too (`limitNameAsk`, `master/coord/limits.go:126-129`; 02). The node call `rename` takes
  no token of it; the limit on a node's calls above is tighter.

Further buckets pace `sync` without ever refusing a request
(`master/coord/limits.go:77-89`, `master/coord/coord.go:609-656`):

| What | Class | Burst | Refill | Effect when empty |
|---|---|---|---|---|
| network maps **built** for one node (§5.4) | sync map | 30 | 3 s | the request waits inside its long-poll until a token is there, then gets the map that is current by then |
| **whole maps sent** to all nodes of one owner together (new in v0.6.0; `limitSyncWhole`, `master/coord/limits.go:90-96,163-208`); maps sent as changes (§5.8) don't count | sync whole, per owner | 3000 | 1 s | the nodes of that owner get theirs one after the other, in the order they came; the request waits inside its long-poll, is answered 204 at the deadline if its turn hasn't come, and keeps its place for the node's next sync |
| **changes** to what a node reports about itself that reach other nodes' maps (§5.3 step 5) | sync change | 20 | 30 s | the change is held back: the coordinator keeps the node's previous report (only `last_seen` moves) until a later sync of the node finds a token |
| a new **`instance` or `client_version`** in a node's report (each has every peer that may open connections to the node start a new key exchange) | sync identity, per node | 5 | 5 min | both are held at their old values in maps; the rest of the change goes through |
| changes of **all nodes of one owner** together, on top of the per-node bucket | sync owner, per owner | 100 | 2 s | as for "sync change": the node's previous report is kept |

A sync is also subject to the "one long-poll per node" rule of §5.4.

A replacement coordinator SHOULD limit these calls similarly; the numbers above are what
upstream clients are known to stay within in normal operation (renewal ≈ once every 4 days,
host certificates on daemon start and sshd changes, service certificates on
`subspace cert issue`, one sync per map received or per 55 s, one gate poll per 55 s per gate
node, two file requests per update at most (10 §4), a rename only when the node's owner asks for one,
one enrollment poll every 3 s per device that enrolls). Clients MUST treat 429 as transient and
MUST NOT call again before the `Retry-After` it carries has passed (on `ssh-host-cert` a SHOULD: 09 §4.3). The limits on renames that go through are kept
below the renewal limit on purpose: each rename retires the node's certificates and costs it a
renewal (§12.3), and a node must never be renamed out of the renewals it needs.

**`Retry-After` on the client.** The upstream control client reads `Retry-After` from every
non-2xx answer: whole seconds (a value ≤ 0 counts as none) or an HTTP date (RFC 9110
§10.2.3; one in the past counts as none), capped at **2 hours** (`maxRetryAfter`; a refusal by §8.1 or §12.2
can ask for days, and no loop of the upstream client waits on those two calls); an
unreadable value counts as none (`client/control/control.go:162-201,295`). Every wait after a
failed call is then at least that long: the sync loop's (§6.1), the renewal retry (§7.1), and
enrollment polling (02), which retries a poll that got no answer, a 429 or a 5xx after a wait
doubling from the poll interval up to 30 s, or as long as `Retry-After` asks if that is longer
(`client/control/control.go:320-365`).

---

## 4. Endpoint index

| Method | Path | Auth | Request | Success | Other statuses | Spec |
|---|---|---|---|---|---|---|
| POST | `/api/v1/enroll/start` | none | `EnrollStart` (at most 16 KiB) | 200 `EnrollStartResponse` | 400, 403 (cross-site `Origin`), 409 (the same signed request sent again), 429, 503 (pending table full, `Retry-After`) | 02 |
| POST | `/api/v1/enroll/poll` | none | `EnrollPoll` (at most 4 KiB) | 200 `EnrollResult` | 202 pending, 403 denied (since v0.6.0 also a cross-site `Origin`), 410 expired/unknown, 400, **429** (per client address, `Retry-After`; §3.1), 500 | 02 |
| GET | `/api/v1/root.pem` | none | — | 200 PEM (`application/x-pem-file`) | — | 01/02 |
| POST | `/api/v1/node/sync` | node, strict | `SyncRequest` | 200 `SignedNetMap`, or the same map as what changed in the one named (v0.5.19; §5.6); 204 | 400, 401, 403, 409, 421, **428** report needed, 429, 500, 503 (stopping, v0.6.0) | **§5** |
| POST | `/api/v1/node/renew` | node, incl. renew-only certificates (strict not required) | `{}` (ignored) | 200 `CertResponse` | 401, 403, 421, **429** (rate limit or not due) | **§7** |
| POST | `/api/v1/node/service-cert` | node, strict | `ServiceCertRequest` | 200 `CertResponse` | 400, 401, 403, 409, 421, 429 | **§8** |
| POST | `/api/v1/node/ssh-cert` | node, strict | `SSHCertRequest` | 200 `SSHCertResponse` | **428** touch needed, 400, 401, 403, 409, 421, 429, 500 | 09 |
| POST | `/api/v1/node/ssh-host-cert` | node, strict | `SSHHostRequest` | 200 `SSHHostResponse` | 400, 401, 403, 409, 421, 429, 500 | 09 |
| POST | `/api/v1/node/gate` | node, strict, gate tranche | `GateConfigRequest`, `{}` or empty | 200 `GateConfig`; 204 (long-poll) | 400, 401, 403, 409, 421, 429, 503 | 11 |
| POST | `/api/v1/node/release` | node | `{}` (ignored) | 200 `ReleaseResponse` | 401, 404 none published, 409, 421, 429, 500 | 10 |
| GET | `/api/v1/node/release/{version}/{platform}/{name}` | node | — | 200 binary (`application/octet-stream`; for a request with `Subspace-Delta-From` and no `Range`, a delta if there is one, with that header in the answer (v0.5.19; 10 §4.4); otherwise gzip-encoded when the request accepts it and has no `Range`, else Go `http.ServeContent`, so also 206 for `Range`, 304 for `If-Modified-Since`/`If-None-Match`, 416, and `HEAD`) | 401, 404, 409, 421, 429 | 10 |
| POST | `/api/v1/relay/sync` | node, strict, relay tranche | `RelaySyncRequest` | 200 `RelaySyncResponse`; 204 | 400, 401, 403, 409, 421, 429, 503 | 08 |
| POST | `/api/v1/node/rename` | node, strict, not a relay or gate tranche | `RenameRequest` | 200 `RenameResponse` | 400 bad name, 401, 403 name taken or rename refused, 409, 421, 429, 500 | **§12** |

421 appears only with `master serve -node-api-mesh-only` and a request not under the mesh
SNI (§2.1). 429 is the per-node rate limit (§3.1) on every node endpoint; on `sync` and
`gate` also "replaced by a newer request" (§5.4); and since v0.5.22 also a limit for all of an owner's nodes on
`ssh-host-cert` and `rename` (§3.1), and one of the bounds of §8.1 on `service-cert` and `rename`; since v0.6.0 such
a limit on release files too (§3.1). Any request can
get 431 for its headers (§2.1). 409 on any node endpoint but `renew` also
means a renew-only certificate (§2.3). A coordinator from before v0.5.15 answers
`POST /api/v1/node/rename` with the plain-text 404 of §3.

**Not of this API, but used by nodes (v0.5.21).** An enrolled upstream client sends `HEAD /healthz`
(no body, no credential needed; [02 §8.2](02-enrollment-and-web.md)) over its pinned connection when
it isn't sure of the time, and takes from the answer nothing but its `Date`; it reads the `Date` of
every other answer to its calls too, whatever the status, release files excepted
(`client/control/control.go:222-249`; §5.10).

**Which answers may be compressed (v0.5.19).** Only 200s, and only to a request whose
`Accept-Encoding` takes gzip:

| Endpoint | Body of the 200 | `Content-Encoding: gzip` |
|---|---|---|
| `node/sync` | a whole map: `SignedNetMap` | from 1 KiB of JSON up |
| `node/sync` | a map as what changed (`application/vnd.subspace.map-delta`) | never |
| `node/gate` | `GateConfig` | from 1 KiB of JSON up |
| `relay/sync` | `RelaySyncResponse` | from 1 KiB of JSON up |
| `node/release/{version}/{platform}/{name}` | the whole file, no `Range` | if the release was published with a compressed copy (as before v0.5.19; 10 §4.2). A delta (10 §4.4) and a range: never |
| `enroll/start`, `enroll/poll`, `root.pem`, `node/renew`, `node/service-cert`, `node/ssh-cert`, `node/ssh-host-cert`, `node/rename`, `node/release` | as in the table above | never |
| any | any answer but a 200 (204, every error, the 428 of `ssh-cert`) | never |

Upstream compresses in one function, `writeLargeJSON` (`master/coord/gzip.go:40-64`), which is called
for these three and nothing else (`master/coord/mapdelta.go:180`, `master/coord/gate.go:110`,
`master/coord/relay.go:417`). An answer that carries a secret is never compressed: an enrollment has
its device code, an SSH certificate its window token. A replacement coordinator MUST keep to that,
and MAY compress less or nothing. A client SHOULD go by the `Content-Encoding` of the answer and not by
this table. The rules, and the padding that hides an answer's exact length, are in §5.9.

Sources: `master/coord/nodeapi.go:31-50`, `core/api/api.go:35-52,475,808`; handlers in
`master/coord/{nodeapi,renew,ssh,gate,release,relay,rename}.go`. Status details for referenced
endpoints, for the index only:

- `ssh-cert` (`master/coord/ssh.go:219-430`): 409 not strict; 400 malformed JSON, bad
  `public_key`, a `requester` longer than 64 bytes (`api.MaxSSHRequester`; `malformed
  request`), or a `principal` that is not a POSIX login name; 403 `gate nodes get no SSH
  certificates` for a caller in a gate tranche (checked before anything else,
  `master/coord/ssh.go:258-264`); 403 `no node "<target>" that this node can reach` for a target that
  doesn't exist and, in the same words, for every node the caller may open **no** connection to
  (changed in v0.5.19, `master/coord/ssh.go:265-274`: a node that may open connections to the caller,
  and is therefore in its map without a name, is such a node too); 403 with the reason when policy
  denies the login on a target the caller may open some connection to, or the principal is not
  granted (a superadmin's own device in a level-0 tranche is granted
  every login, 04 §2.7);
  **428** with an `SSHCertResponse` carrying `approve_url` and `approval` when a key touch
  is required and not yet approved (this 428 body is *not* an error object); **409**
  `calling node has no mesh address` (only for a caller without a mesh address, after
  policy has allowed it); 500 CA missing or signing failure.
  The request's optional string field **`requester`** (`core/api/api.go:758-768`; omitted
  when empty) says which local user of the node asks; the upstream daemon sets it to
  `"uid:<decimal uid>"` from the peer credentials of its local socket, over whatever its caller
  sent, and leaves it empty where it can't tell its callers apart. A pending touch approval
  answers only for the node, target, principal, **public key and `requester`** it was asked
  for: an `approval` id presented with another key or another `requester` is treated like one
  that does not exist (the caller gets a new 428 with an approval of its own, and the one named
  stays as it is). Pending approvals are bounded per calling node and requester
  (`master/coord/ssh.go:40-53,321-356`): at most **4** per non-empty `requester`, at most **16**
  for requests without one, and at most **64** per node in all; a new one past its requester's
  bound replaces that requester's oldest, and past the node's bound the node's oldest. A
  coordinator from before these rules ignores the field. Details in 09.
- `ssh-host-cert` (`master/coord/ssh.go:494-548`): 409; 400 malformed or bad host key; 403 node not active;
  500 CA missing; **429** with `Retry-After` and `too many requests; try again in <n>s` when the owner's nodes
  have had 1000 at once and then one a minute (new in v0.5.22, §3.1; `master/coord/ssh.go:529-531`); 500
  signing. The response carries `fqdn` (09).
- `gate` (`master/coord/gate.go:67-139`): 409; 503 `route assertion key not ready`; 400
  `malformed request` (a body that is neither empty nor JSON); 403 unless the caller is an
  **active** node in a **gate** tranche. The request may carry `GateConfigRequest`
  (`core/api/api.go:810-825`):

  | JSON | Type | Presence | Meaning |
  |---|---|---|---|
  | `known_version` | uint64 | omitempty | `version` of the `GateConfig` the caller holds |
  | `lease_expires` | time | omitzero | `lease_expires` of the `GateConfig` the caller holds |

  With **both** set the coordinator long-polls like `sync`: it answers 200 at once when the
  configuration's `version` differs from `known_version`, when `lease_expires` is half over
  (now ≥ `lease_expires` − 5 min) or lies later than the lease it would give now; otherwise it
  waits for a store commit, an expiry instant (§5.5), that half-lease point or the 55 s
  deadline (**204**, empty body: keep the configuration and its lease, poll again). One waiting
  poll per gate node: a newer one ends the older with **429**, `Retry-After: 1`,
  `replaced by a newer poll from this node`. Without both fields (an empty body or `{}`) the
  configuration is returned at once, every time. Its `version` is a digest of the
  configuration without its times (never 0): callers MUST compare it for equality only. The lease
  is 10 min (`master/coord/gate.go:26`). Details in 11.
- `release` / release files (`master/coord/release.go:410-473`): no strict or status
  check beyond `nodeAuth`; 404 when nothing is published or the file is not found. A file is
  answered with `Content-Encoding: gzip` when the request
  has `Accept-Encoding: gzip`, no `Range`, and the release was published with a compressed copy
  (10 §4.2). **(v0.5.19)** A request that names the binary the node has, by its SHA-256 in lower-case
  hex, in `Subspace-Delta-From` (`core/api/api.go:228-234`) and has no `Range` is answered with a delta
  from that one if the coordinator has it: the answer then repeats the header, and any answer without
  the header is the file itself (`master/coord/release.go:434-443`; 10 §4.4). Every 200 for a file
  carries `Vary: Accept-Encoding, Subspace-Delta-From` (`master/coord/release.go:433`).
- `relay/sync` (`master/coord/relay.go:375-437`): 409; 503 `relay ticket key not ready`;
  400; 403 unless an active relay; a simple long-poll (answers when
  `version != known_version`, else 204 at the deadline), waking on store commits and expiry
  instants. Its `version` is a digest: equality only (08).

---

## 5. `POST /api/v1/node/sync`

The node's long-poll for its network map. It doubles as the node's state report
(endpoints, ports, observed peer addresses, versions).

### 5.1 Request: `SyncRequest` (`core/api/api.go:120-187`)

| JSON | Type | Encoding | Presence | Meaning |
|---|---|---|---|---|
| `known_version` | uint64 | number | always | `version` of the map the node currently applies; `0` = none (also while it fails closed, §6.3) |
| `endpoints` | []AddrPort | strings | omitempty | the node's own local candidate addresses, **in preference order** |
| `wg_port` | uint16 | number | always | the node's WireGuard UDP listen port |
| `pq_port` | uint16 | number | always | the node's key-exchange (keyx, 06) UDP port (upstream client: `wg_port + 1`). The coordinator keeps it only if it is `wg_port + 1`, or ≥ 1024 and ≠ `wg_port` (§5.3) |
| `ssh_port` | uint16 | number | omitempty | port of the daemon's managed sshd on the mesh address; 0/absent = not running. The coordinator keeps it only if it is 22, 822 or ≥ 1024 (§5.3) |
| `observed` | []ObservedEndpoint | objects | omitempty | where this node currently sees its peers (§5.2). An observation only *confirms* an address the peer reported itself and adds none (04 §6.2) |
| `mapped` | []AddrPort | strings | omitempty | this node's public mapping(s) as relays report them (userspace datapath only) |
| `nat` | string | — | omitempty | `""`, `"none"`, `"endpoint-independent"`, `"symmetric"`, `"unknown"` |
| `client_version` | string | — | always | the client's build version, set at link time (`core.Version`, `core/core.go:10-12`): a release `vX.Y.Z` (every binary of the signed v0.5.22 release reports `"v0.5.22"`: `scripts/publish.sh:153-173,602-618` takes the version as its argument, `vX.Y.Z` and nothing else, and builds with it), or, for a build made with no version given, what `git describe --tags --always --dirty` prints (`scripts/release.sh:171`, `scripts/deploy-next.sh:89`): the tag itself at a tagged commit, `vX.Y.Z-N-g<commit>` some commits after one (e.g. `"v0.5.14-38-g83679e0"`), either with `-dirty` after it for a modified tree; a build outside any of these reports `"dev"`. Peers are told the value as the coordinator kept it (`peers[].client_version`, 04 §5; §5.3 here), since v0.5.22 only if it has one of the forms just named other than `dev`, and go by it: a node sends punch calls (07 §3.15, §10.2) only to a peer whose value is a release from `v0.5.16` on, or a build made after one (§9) |
| `ssh_host_legacy` | bool | — | omitempty | `true` when the system sshd was configured by an old `subspace ssh setup-host` that accepts only plain-login SSH principals. The coordinator neither keeps nor uses it: SSH certificates never carry the plain login (09). Diagnostic only; a host that reports it needs `setup-host` run again. A new client MAY omit it |
| `datapath` | string | — | always | `"kernel"` or `"userspace"`: the second for every client that reads and writes WireGuard's UDP socket itself, whatever its WireGuard engine (05 §8) |
| `os` | string | — | always | Go `GOOS`, e.g. `"linux"`, `"darwin"` |
| `arch` | string | — | always | Go `GOARCH`, e.g. `"amd64"`, `"arm64"` |
| `caps` | []string | strings | omitempty | optional sync features this client understands (§5.1.1) |
| `report_hash` | bytes | base64 (std, padded) of 32 bytes | omitempty | stands for all the report fields when they are what the coordinator last accepted from this node (§5.1.2) |
| `need_kem` | bool | — | omitempty | asks for every peer's static KEM key in full (§5.1.3) |
| `map_hash` | bytes | base64 (std, padded) of 32 bytes | omitempty | **New in v0.5.19.** SHA-256 of the `payload` of the signed map this node has at hand, with the KEM keys of that map's peers (`api.MapHash`, `core/api/mapdelta.go:49-53`): the coordinator may send the next map as what changed in it (§5.6, §5.8). It is the map of `known_version`, or, when that is 0 because the map's lease ran out or the node was refused, the one the node held before (§6.1). It says nothing about a map being in force and is no part of the report (§5.1.2). A client sends it only in a request whose `caps` list `map-delta`. A coordinator before v0.5.19 ignores it as an unknown field |
| `instance` | string | — | omitempty | a random token the daemon makes each time it brings the tunnel up (upstream client: 8 random bytes as 16 lowercase hex digits, `client/daemon/daemon.go:619-628`); part of the report. The coordinator passes it to the peers that may open connections to this node, and to the nodes that may use it as an exit node (`Peer.instance`, 04 §5.4 and §12.5), which re-key at once when it changes. A client SHOULD send one: without it its peers can't tell that it restarted, and (without `-withhold-from-old-clients`) reply-only peers are not trimmed for it (04 §5.2) |
| `key_changes` | []string | strings | omitempty | **New in v0.5.18.** The node ids of the peers this node left out of the map it holds because their keys are not the ones their node id was first seen with (04 §10.2), sorted; absent when there are none. Part of the report (§5.1.2). The coordinator acts on nothing in it: it logs it (§5.3). A coordinator before v0.5.18 ignores it as an unknown field |

`ObservedEndpoint` (`core/api/api.go:960-964`):

| JSON | Type | Meaning |
|---|---|---|
| `peer` | string | the peer's node id |
| `addr` | AddrPort | the source address this node's WireGuard sees that peer at |

Example:

```json
{
  "known_version": 4181,
  "endpoints": ["192.168.1.20:51820", "[2001:db8::20]:51820"],
  "wg_port": 51820,
  "pq_port": 51821,
  "ssh_port": 41822,
  "observed": [{"peer": "k2v6xq4m7b3nqz5wfh2c6r3t7y", "addr": "198.51.100.20:51820"}],
  "client_version": "v0.6.0",
  "datapath": "kernel",
  "os": "linux",
  "arch": "arm64",
  "caps": ["kem-hash", "pq-resp-tag", "pq-sealed-frames", "report-hash", "map-delta"],
  "map_hash": "FvTEUlw60fbyDG3J+E0aoLHsIYNrjz7sYwSNgW/eXuk=",
  "instance": "5f0c2a9be41d7730"
}
```

#### 5.1.1 Sync capabilities

Optional features of the sync exchange are negotiated by name, in both directions
(`core/api/api.go:189-247`, `core/api/mapdelta.go:29-31`, `master/coord/nodeapi.go:200-202,214`):

| Name | Client lists it in `caps` when | Coordinator lists it in `Subspace-Sync-Caps` when |
|---|---|---|
| `kem-hash` | it keeps its peers' static KEM keys and accepts `mlkem_static_sha256` in place of a key, asking with `need_kem` for one it lacks (§5.1.3) | it may send keys by hash |
| `report-hash` | it may send `report_hash` instead of an unchanged report (§5.1.2) | it reads `report_hash` |
| `map-delta` (new in v0.5.19) | it takes a map that comes as what changed in the one it names in `map_hash` (§5.6, §5.8) | it may answer that way |
| `pq-resp-tag` | its key exchange answers an Init2 with a Resp2 and yields as 06 describes (the peer capability of the same name, 04 §5.5) | never: the name says nothing about the sync exchange |
| `pq-sealed-frames` (new in v0.5.19) | its key exchange opens sealed frames (06 §6.4, §7.11; the peer capability of the same name) | never, likewise |
| `pq-wg-port` (new in v0.5.19) | its WireGuard socket is its own and it takes key-exchange frames there too (06 §7.12; the peer capability of the same name) | never, likewise |

- The coordinator MUST use a feature only with a client whose request lists it, and MUST ignore
  capability names it doesn't know. The upstream coordinator sets the response header
  `Subspace-Sync-Caps: kem-hash, report-hash, map-delta` (up to v0.5.18: `kem-hash, report-hash`) on
  every answer to a sync that got past the strictness check (200, 204, 400, 403, 428, 429
  "replaced", 500; not on 401, on the 409s, on the rate-limit 429 or on 421).
- The header value is a comma-separated list; a receiver splits every header line at commas,
  trims spaces and compares names exactly (`api.HasCap`). Unknown names MUST be ignored.
- A coordinator that sends no such header (or an empty one) supports none of these features; a
  client MUST then send its report in full and expect every key in full.
- For `report-hash` a client MUST wait until it has seen the name (§5.1.2). For `map-delta` it need
  not: it MAY send `map_hash` from its first sync on, because a coordinator that doesn't know the
  field ignores it and sends the map whole, and the answer's content type says which it is (§5.6).
  Upstream does. A client MUST NOT send `map_hash` without listing `map-delta` in the same request.
- **`pq-resp-tag`** is the client's word about its own key exchange, carried in `caps` because
  that is where a client lists what it understands. A coordinator that knows the name keeps it
  as part of the node's report (§5.3 step 4) and puts the peer capability `pq-resp-tag` on
  this node's entry in its peers' maps, for as long as the node's reports list it and the
  coordinator holds a report of the node (04 §5.5): whatever the deployment's
  `-withhold-from-old-clients` and whatever the node's `client_version`. A coordinator that
  does not know the name ignores it, and the node's peers go on with the older form. The name
  is **not** listed in `Subspace-Sync-Caps`, and neither are the two below
  (`master/coord/nodeapi.go:202`): a client learns that its coordinator passes such a name on only
  from its peers' `caps`. A client MUST NOT list `pq-resp-tag` unless it implements what
  06 specifies under that name, and SHOULD list it once it does: its peers send it nothing but Init2 once their maps list it,
  which a client without the form never answers.
- **`pq-sealed-frames` and `pq-wg-port` (v0.5.19)** are words of the same kind, and the coordinator does
  with each exactly what it does with `pq-resp-tag`: one bit of the node's report, copied onto the
  node's entry in its peers' maps while its reports list the name (`core/api/api.go:204-211`,
  `master/coord/netmap.go:341-365`; 04 §5.5). A client MUST NOT list `pq-sealed-frames` unless it
  opens sealed frames as 06 §6.4 and §7.11 specify, and SHOULD list it once it does: a peer whose map lists it seals every exchange it
  starts with this node, and there is no falling back. A client MUST list `pq-wg-port` only while
  key-exchange frames that arrive at its WireGuard port (`wg_port`) reach its key exchange: a client
  whose WireGuard runs in the kernel does not list it, because the kernel takes nothing but its own
  messages there. Upstream lists it on the userspace datapath only
  (`client/daemon/sync.go:246-251`).

#### 5.1.2 The report by hash

An idle node's report, with one observation per peer, is most of what it sends. A client that
lists `report-hash` MAY replace an unchanged report by its hash:

- **Digest.** `report_hash` = SHA-256 over the JSON encoding of the full `SyncRequest` with
  `known_version` set to 0 and `report_hash`, `need_kem` and (v0.5.19) `map_hash` removed
  (`api.ReportDigest`, `core/api/api.go:249-257`). **Interop note:** the coordinator computes the
  digest it stores from the request **as it parsed it**, re-encoded by Go's `encoding/json`
  (`master/coord/nodeapi.go:245-246`): fields in the order of the table in §5.1, `omitempty` fields
  absent when empty/zero/false, no insignificant whitespace, addresses in Go's canonical text form
  (`netip.AddrPort`: IPv4 `a.b.c.d:port`, IPv6 `[x:…]:port` lower case and zero-compressed), strings
  with Go's escaping (`<`, `>`, `&`, U+2028 and U+2029 as `\u00XX` / `\u20XX`), unknown fields
  dropped. So the bytes hashed begin `{"known_version":0,` and, for the example above, are the
  example on one line without spaces, with `known_version` 0 and without `map_hash`. A client whose
  digest differs from what Go would produce is never matched and is answered 428 each time
  (harmless: it then sends the report in full, as below). `caps`, `instance` and (v0.5.18)
  `key_changes` are part of the digest (`key_changes` comes last in the encoding, after `instance`;
  a coordinator before v0.5.18 drops it as an unknown field when it re-encodes, so a client with a
  non-empty `key_changes` is never matched by hash there and sends its report in full every time,
  which is harmless); the digest covers the report **as sent**, before the coordinator's own
  filtering (§5.3 step 4). A coordinator before v0.5.19 does not know `map_hash` and drops it when
  it parses the request, so it computes the same digest as this client.
- **By-hash request.** The request then carries only `known_version`, `caps`, `report_hash`
  and, where they apply, `need_kem` and `map_hash` (`client/control/control.go:479-480`). Every other
  field is absent, or present with its zero value: upstream's encoder writes those marked "always" in
  §5.1 (`"wg_port":0`, `"client_version":""`, …), and the coordinator reads none of them in a request
  that has a `report_hash`. The coordinator looks up the report it last stored for
  the node (in memory; one per node, replaced by every full report); if its digest equals
  `report_hash` it proceeds as if that report had been sent again (§5.3 step 4, with the
  address of *this* request as `public`).
- **428.** If the coordinator holds no report with that digest (it restarted, or the last full
  report was another one) it answers **428** `{"error":"no report on record under this hash;
  send the report in full"}` (`api.SyncReportNeeded`, `master/coord/nodeapi.go:236-243`), and
  the client MUST repeat the request with the full report.
- **When a client may send the hash.** A client MUST NOT send `report_hash` unless the sync
  it made **immediately before** was answered 200 or 204 **with `report-hash` listed in
  `Subspace-Sync-Caps`**, and the report has the same digest as the one sent or named in that
  sync. A coordinator that does not read the field would take a by-hash request for a report
  with nothing in it (ports 0, no endpoints, empty `client_version`). The upstream client
  therefore sends the report in full on a new control client (every start, every
  certificate renewal, every network change or wake, every 401), whenever the report changed,
  and after any sync that failed or was cut short; it reads the capability list from every 200
  or 204 answer to a sync, **including an empty one** (a coordinator that lists nothing)
  (`client/control/control.go:266-273,406-496`). (v0.5.19) A 200 whose changes don't make a map of
  the one named (§5.8) counts as an answered sync here: the coordinator has the report, and only the
  map is asked for again (`client/control/control.go:467-478`).
- **Repeated 428.** A coordinator that answers 428 twice in a row to by-hash requests (it may
  compute the digest differently) gets full reports for 15 minutes, 15 minutes longer for each
  further time in a row up to 16×; a by-hash sync that is answered resets the count
  (`client/control/control.go:51-54,486-491`).

#### 5.1.3 Static KEM keys by hash

A peer's static KEM public key (the sx1 keyx encapsulation key, 06 §2.4: ML-KEM-1024 ‖ P-521
point, **1701 bytes**, 2268 base64 characters; still carried in the JSON field
`mlkem_static_pubkey`) never changes for a node id and is most of a map. To a client that lists
`kem-hash`, the coordinator MAY send a peer
with `mlkem_static_sha256` (base64 of the 32-byte SHA-256 of the key, `api.KEMHash`) **in place
of** `mlkem_static_pubkey`, for peers whose key the node has or, since v0.5.19, may be expected to
have (04 §5.3). Transport-level rules (`core/api/api.go:259-284`,
`client/control/control.go:498-553`, `client/daemon/sync.go:431-480`,
`master/coord/nodeapi.go:319-332,400-409`, `master/coord/mapdelta.go:146-169`):

- A client that lists `kem-hash` MUST keep, per peer node id, the KEM key it was last sent,
  and persist those keys next to the stored signed map (the stored map may itself name keys by
  hash; 12 §12.5.1). On receiving a verified map it fills in every peer that
  has no `mlkem_static_pubkey` but has `mlkem_static_sha256` from its kept keys, using a kept
  key **only if its SHA-256 equals the hash named**.
- If any such peer is left without a key, the client MUST NOT apply or store that map: it
  keeps the map it holds and syncs again with `need_kem: true`, the `known_version` it
  actually holds, and the `map_hash` it would send without `need_kem`. This is an ordinary step and not
  an error: it can follow **any** map, the first one after a restart of the coordinator above all.
  The coordinator answers such a request with a map that carries every key in
  full, at once (§5.4). If a map requested with `need_kem` still lacks keys, the
  upstream client records `the coordinator's network map names <n> ML-KEM keys by a hash this
  node holds no key for, also when asked for the keys; keeping the map held` and retries with
  the error backoff, still with `need_kem`.
- When a map is applied, the kept keys become exactly the keys of that map's peers (keys of nodes
  that are no longer peers are forgotten). So a client that lists `kem-hash` and sends a
  `known_version` ≠ 0 or a `map_hash` says that it holds the keys of all peers of the map it names,
  and MUST NOT send either for a map of which it lacks one: it then sends `known_version: 0` and no
  `map_hash`, and gets every key.
- **Which keys go by hash (changed in v0.5.19;** `hasKey`, `master/coord/mapdelta.go:146-169`**).** None
  unless the request lists `kem-hash` and does not set `need_kem`. Otherwise the keys of these peers,
  by the first line that applies:

  | The coordinator | Keys sent by hash |
  |---|---|
  | has a record of the map it last sent this node, and the request's `known_version` is that map's version | those of the peers of that map |
  | still has the map that `map_hash` names (§5.4) | those of the peers of that map |
  | has neither (it restarted, or the last map it sent never arrived), and the request has a `known_version` ≠ 0 or any `map_hash` | those of every peer enrolled at least **24 hours** ago (`NetMapLeaseValid`) |
  | has neither, and the request names no map | none |

  The third line is a guess: which peers the node's map had is not known, but most of them are the
  ones it has now, and it holds their keys. A peer that was not among them comes by a hash the node
  has no key for, and costs one more request with `need_kem`. (Up to v0.5.18 only the first line sent
  keys by hash; in every other case all keys went in full.)
- The coordinator treats a request as "the node lost its map" (and sends everything in full, §5.4)
  when the request does not list `kem-hash` although the map last sent named keys by hash (a client
  that dropped the feature but kept its stored map and that map's version).
- A client that does not list `kem-hash` always gets every key in full.

### 5.2 What a client sends (upstream behaviour; normative where marked)

Built anew for every sync (`client/daemon/sync.go:221-253`):

- `endpoints`: every address on every interface that is up and not loopback, excluding
  link-local, `100.64.0.0/10` (CGNAT/Tailscale) and IPv4 `/32` (point-to-point tunnel)
  addresses, each paired with `wg_port`; the address the OS uses as the source for the
  default route (UDP "connect" to `192.0.2.1:9`, from a socket pinned like the daemon's
  others while an exit node is in use, so that the exit routes don't make the mesh interface
  the answer) is moved to the front; then the list is cut to **8** entries
  (`client/daemon/daemon.go:961-1002,1941-1954`). Order is the node's preference and the
  coordinator preserves it (§5.3).
- `observed`: for each WireGuard peer whose current endpoint is valid, not a relay
  virtual address, not loopback, and whose last handshake is at most **15 minutes** ago, one
  entry `{peer: <node id from the current map>, addr: <that endpoint>}`, **sorted by `peer`,
  then `addr`** (`client/daemon/daemon.go:1906-1939`).
- `mapped` and `nat`: only on the userspace datapath (from the relays, see 07)
  (`client/daemon/sync.go:246-251`). An upstream Linux node behind NAT uses the userspace
  datapath by default (02 §3.2), so it reports them too.
- `ssh_port`: the managed sshd's current port, 0 if not running.
- `ssh_host_legacy`: whether `/etc/ssh/sshd_config.d/50-subspace.conf` exists without an
  `AuthorizedPrincipalsCommand ` line (`client/sshd/sshd.go:803-813`).
- `caps`: `kem-hash`, `pq-resp-tag` and `pq-sealed-frames` always, in that order
  (`client/daemon/sync.go:234-238`); after them `pq-wg-port` on the userspace datapath only
  (`client/daemon/sync.go:246-251`); after those `report-hash` and `map-delta`, added by the control
  client (`client/control/control.go:434-438`). The order means nothing to the coordinator, but it is
  part of the digest (§5.1.2), so it MUST NOT vary from sync to sync. `instance`: this session's
  token; `need_kem`: §5.1.3.
- `map_hash` (v0.5.19): of the last map the client took (§5.6), or of the stored map it started from,
  whether or not that map is still in force (§6.1). Absent when it has none, and for an hour after an
  answer whose changes didn't make a map (`client/control/control.go:439-447`).
- `key_changes` (v0.5.18; `client/daemon/sync.go:244-246`, `client/daemon/pins.go:159-170`): the
  node ids of the peers the map last applied was taken without (04 §10.2), sorted byte-wise;
  nothing when the last map applied was taken whole. It is sent with every sync for as long as
  that holds, not once.
- A client MUST emit its report deterministically: the same state MUST give the same bytes on
  every sync (in particular `observed` in a canonical order, e.g. sorted by `peer`, then
  `addr`). Otherwise the report-by-hash of §5.1.2 never applies. (The coordinator sorts the
  observations it stores, §5.3, so a reordered list is not a change of live state.)

### 5.3 Coordinator processing (`master/coord/nodeapi.go:191-258`)

In this order:

1. If not strict → **409** `{"error":"node identity changed; renew the node certificate"}`
   (body not read).
2. Set the `Subspace-Sync-Caps` response header (§5.1.1). Parse the body (§3) → **400**
   `{"error":"malformed request"}` on failure. **(v0.6.0)** A *long* report, one whose request has more than
   64 KiB or doesn't state its length, is read one at a time for each node: a second one gets **429** with
   `Retry-After: 1` and `{"error":"a long report of this node is being read already"}`, and the body of the
   earlier one has to arrive now or fails. Of all nodes together two long reports are decoded at a time; others wait
   (`master/coord/reportroom.go:15-86`, `master/coord/nodeapi.go:204-210`). A report gets that
   long in a mesh of about a thousand nodes. A client
   SHOULD send `Content-Length`.
3. If the caller's node is in the relay tranche → **403**
   `{"error":"relays are not mesh peers; use /api/v1/relay/sync"}`.
4. Establish the node's report. If `report_hash` is non-empty: the stored report with that digest, or **428**
   (§5.1.2). Otherwise read it from the request and store it, with its digest, for later by-hash syncs
   (`master/coord/nodeapi.go:471-509`, `master/coord/coord.go:760-782`). **(v0.5.18; what counts and how often
   it is logged changed in v0.5.22)** A report read in full also has its `key_changes` looked at
   (`peersAmong`, `master/coord/nodeapi.go:247`, `master/coord/keychanges.go:90-117`): the ids that are
   **peers of the reporting node** are taken, in the map it was sent last or by the rules of the moment, each
   once, sorted, at most 16 of them; any other id is dropped. When that set differs from the one the log last
   named for this node, the coordinator logs, at error level, `a node reports peers whose keys are not the
   ones it first saw under their node ids, and has left them out; a node's keys never change here, so check
   the store and this host` with the node and the ids: **one such line per node and hour**. A set that changed
   within the hour is logged with the node's first sync after it, by hash or in full. When a node that was
   logged reports none any more, that is logged at once, at info level (`logKeyChanges`,
   `master/coord/nodeapi.go:249`, `master/coord/keychanges.go:60-88`). Nothing else follows: the request is
   answered as any other, the ids are not stored, no map changes, and no other node is told. A coordinator
   MUST accept the field and SHOULD bring it to its operator's notice; it MUST NOT treat it as a reason to
   refuse the node. The node's live state is kept **in memory only** (not in the persistent store, not
   audited) (`master/coord/coord.go:148-172`):
   - `wg_port` copied; `last_seen` = now. `ssh_host_legacy` is not kept.
   - `pq_port`: kept if non-zero and either `wg_port + 1` (with `wg_port` ≠ 0) or
     ≥ 1024 and ≠ `wg_port`; anything else becomes `0`, and peers then reach the node's PQ
     exchange only through the relay path until its own messages show where it is
     (`cleanPQPort`, `master/coord/nodeapi.go:543-553`).
   - `ssh_port`: kept if 22, 822 or ≥ 1024; anything else becomes `0` (no managed sshd)
     (`cleanSSHPort`, `master/coord/nodeapi.go:554-562`). 822 is the managed sshd's fallback
     port (09 §5.2).
   - `client_version`: kept if empty or, after ASCII lower-casing, 1–64 bytes of `a-z`, `0-9`, `.`, `-`, `+`,
     `_`; anything else becomes `""` (`cleanVersion`, `master/coord/enroll.go:175-182`). `v0.5.16` and
     `v0.5.14-38-g83679e0` pass as they are. **(v0.5.22)** The coordinator keeps and shows its operator the
     value so, but puts it into the peers' maps only if it has the form of a build's version, `vX.Y.Z` or
     `vX.Y.Z-N-g<commit>`, either with `-dirty` (each number of 1–9 digits, `<commit>` of 4–40 lower-case hex
     digits); with any other, `dev` included, the node's entry has no `client_version` (`buildVersion`,
     `master/coord/netmap.go:408-416`, `core/release/release.go:280-309`). A client MUST take an absent one as
     unknown.
   - `instance`: kept if empty or 1–32 bytes of `a-z`, `0-9` (no upper case);
     anything else becomes `""` (`cleanInstance`, `master/coord/enroll.go:184-191`).
   - `caps`: whether the list names `pq-resp-tag`, `pq-sealed-frames` and `pq-wg-port` (the last two
     since v0.5.19) is kept as one bit each of the report
     (`master/coord/nodeapi.go:477-478`; names are matched as in §5.1.1). A by-hash request takes
     the bits from the stored report, like every other report field. `kem-hash` and `map-delta` are
     read from each request and are not part of the stored state; no other name is kept.
   - `datapath`: kept only if `kernel` or `userspace`; anything else becomes `""`
     (`master/coord/nodeapi.go:564-571`).
   - `nat`: kept only if one of `none`, `endpoint-independent`, `symmetric`, `unknown`;
     anything else becomes `""` (`master/coord/nodeapi.go:573-580`).
   - `endpoints`: each entry is unmapped (`::ffff:a.b.c.d` → `a.b.c.d`) and kept if *usable*
     (below), not already present, and fewer than **16** kept so far; order preserved
     (`master/coord/nodeapi.go:483-488`, `master/coord/netmap.go:26`).
   - `observed`: for each entry, the address is unmapped (`::ffff:a.b.c.d` → `a.b.c.d`);
     it is dropped if `peer` is empty, equals the caller's own id, the address is not
     *usable* (below), it duplicates an earlier kept entry, or **64** are already kept.
     Unknown peer ids are kept here and filtered later (04 §6.2). The kept entries are then
     **sorted by `peer`, then `addr`** (`master/coord/nodeapi.go:489-501`).
   - `mapped`: each entry is unmapped and kept if usable, not a duplicate, and fewer than **8**
     kept.
   - *Usable* (`master/coord/nodeapi.go:511-541`): valid, port ≠ 0, and the (unmapped) IP has
     no zone, is not unspecified, multicast, loopback, link-local unicast, link-local or
     interface-local multicast, and lies in none of the deployment's mesh ranges (`mesh_cidr`)
     and none of these ranges no node is reached at:

     | Range | What |
     |---|---|
     | `0.0.0.0/8` | "this network" |
     | `100.64.0.0/10` | carrier-grade NAT (and other overlays' addresses) |
     | `192.0.0.0/24` | IETF protocol assignments |
     | `198.18.0.0/15` | benchmarking |
     | `240.0.0.0/4` | reserved, including `255.255.255.255` |
     | `100::/64` | discard-only |
     | `2001:2::/48` | benchmarking |
     | `fd73:7562:7370::/48` | the relay path prefix (`api.RelayPathPrefix`, 07): addresses clients give a peer "through a relay" |

     Private ranges (10/8, 172.16/12, 192.168/16, the rest of fc00::/7) are kept: two peers on
     one LAN reach each other only there. The filter applies alike to `endpoints`, `observed`
     and `mapped`. A replacement coordinator MUST NOT put an address in these ranges into a
     map as a node's endpoint: peers would send their handshakes, key exchanges and probes
     there, and an address in the relay path prefix would make a peer send this node's
     traffic through a relay to another peer.
   - `public`: the IP part of the TCP peer address of this request (`RemoteAddr`),
     unmapped; taken from every request, also a by-hash one. This is the node's NAT's public
     address when behind NAT. It is exposed to the node as `self.public_addr` and to peers as a
     candidate (04 §6.3). A coordinator behind a TCP/TLS-terminating proxy would see the proxy
     instead; `master` terminates TLS itself.
5. Replace the node's live state (`master/coord/coord.go:599-758`). It counts as changed when
   there was none, or when any of `client_version`, `instance`, the `pq-resp-tag`,
   `pq-sealed-frames` and `pq-wg-port` bits, `endpoints`, `public`,
   `wg_port`, `pq_port`, `ssh_port`, `observed`, `mapped` (the list itself, because a peer's
   observation may confirm an entry) or the node's *mapped candidates* changed. The mapped
   candidates are empty unless `nat` is `endpoint-independent`; then they are the `mapped`
   entries whose IPv4 address equals `public`, or that are IPv6 and lie in the /64 of `public`
   or of one of the node's reported `endpoints` (`master/coord/coord.go:174-214`; a relay's word
   for a mapping is not taken for any other host). `last_seen`, `datapath` and `nat` by itself
   do not count.
   `endpoints` and `mapped` are compared in order. Then:
   - a **changed** report of a node that is **not active** (quarantined, disabled, owner
     suspended, keys expired: it is in nobody's map) is stored without raising the version;
   - first, if the node is active, had a state, and its `instance` or
     `client_version` differs from the stored one, a token is taken from its *sync identity*
     bucket (§3.1: burst 5, one per 5 min). Without one, both fields keep their old values
     and the rest of the report is processed as below. Peers then keep the node's old
     `instance` (04 §5.4) and old version until a token is free, so they neither re-key at
     once after the node's restart nor switch wire forms;
   - otherwise a changed report (other than a node's first since the coordinator started)
     takes a token from the node's *sync change* bucket (§3.1: burst 20, one per 30 s) and one
     from its owner's *sync owner* bucket (burst 100, one per 2 s, shared by all of the owner's
     nodes). Without both, the previous state is kept, with only `last_seen` updated, and
     nothing else happens; the change is taken up by a later sync of the node;
   - otherwise the state is stored, the **live-state counter** is incremented and every
     waiting long-poll wakes. The wake is gathered: the first change starts a
     500 ms window (`ChangeDebounce`) and every waiting sync wakes once at its end for all the
     changes in it (`master/coord/coord.go:652-655,733-758`). The version counts each change at once;
     only the wake is delayed.
6. Long-poll (§5.4).

### 5.4 Long-poll semantics

Designed so that one node's reports, a commit, or a misbehaving node do not make the
coordinator build, sign and send a full map to every node each time
(`master/coord/nodeapi.go:260-469`, `master/coord/limits.go:137-316`, `core/api/api.go:50`):

**When the coordinator stops (new in v0.6.0).** Wherever the request waits below, a coordinator that is told to stop
answers it at once with **503**, `Retry-After: 1` and `{"error":"the master is stopping; ask again in a moment"}`
(`endPoll`, `master/coord/nodeapi.go:62-68`; the gate configuration and `relay/sync` alike). Up to v0.5.22 the polls
were left waiting for up to 10 s and then cut off with the connection. A client MUST take it as a failed sync like any
other (§6.1): the upstream client keeps its map and asks again after 1 to 3 s. A coordinator SHOULD NOT answer 204
early instead: an upstream relay waits out 30 s after one ([08 §4](08-relay-coordinator.md)).

**Whole maps in turn (new in v0.6.0).** Before a map is sent whole, the request may have to wait for its owner's turn
(§3.1). After the wait the map is built again, so what goes out is the current one
(`master/coord/nodeapi.go:422-437`).

```
slot := the node's one sync slot; an older waiting sync of the same node is ended:
        429, Retry-After: 1, {"error":"replaced by a newer sync from this node"}
base := the map map_hash names, if it is one of the (at most two) maps kept for this node;   # v0.5.19
        the node's other kept maps are forgotten (below). A map goes out as changes in base
        only if this request's caps list map-delta (v0.5.22)
deadline := now + LongPoll            (LongPoll = 55 s, api.DefaultLongPoll)
if the coordinator started less than StartHold (5 s) ago and known_version != 0:
        wait until StartHold has passed
known := known_version
loop:
    ver   := version()                (§5.5)
    last  := the record of the map last SENT to this node by this process, if any:
             its version, content digest, lease_expires, send time, peer ids, whether it
             named keys by hash, whether it was itself a resend
    holds := last exists and last.version == known_version
    stale := holds and now >= last.lease_expires − 12 h        (half of NetMapLeaseValid)
    lost  := !holds or need_kem or (last named keys by hash and the request lacks kem-hash)
    if ver != known and holds and !lost and !stale and stands(last):            # v0.5.18
        known := ver                  # the change shows in no part of this node's map: wait on, nothing built
        note on last what it stands for now (below)                             # v0.5.19
    else if ver != known or ((lost or stale) and no resend limit is pending):
        take a token from the node's "sync map" bucket (§3.1); if there is none, wait for it
            (inside the deadline) and start the loop over
        build the node's map at version ver; digest := SHA-256 of its content without
            version, issued, lease_expires and tickets (the ticket destinations count, and
            so does the public ticket key the bundles will be signed with)
        same := last exists and digest == last.digest
        if same and !lost and !stale:
            known := ver                                  # nothing new for this node: wait on
            note on last what it stands for now (below)                         # v0.5.18
        else if same and lost and last was a resend and now − last.sentAt < ResendEvery (1 min)
                and !(need_kem and last named keys by hash):                    # v0.5.19
            known := ver; pending resend limit until last.sentAt + 1 min
        else:
            fill in KEM keys (by hash where §5.1.3 allows), sign tickets and map, record it as last,
            keep the signed map for this node if the request lists map-delta,   # v0.5.19
            reply 200: the map as what changed in base if that is worth it, else whole (below)
    wait for: any watched store commit | any live-state change | the resend limit ending |
              deadline | replaced | client gone
        deadline    → reply 204 No Content (empty body)
        replaced    → reply 429 as above
        client gone → return without a response

stands(last) :=                                                       # changed in v0.5.19
       last records what it was last found to be the current map for: the snapshot of the store
           and the count of live-state changes at that moment
   and since that snapshot no commit, and no time passed, changed what may show in every map
   and since that snapshot no commit changed what may show in this node's own map
   and since that count no live-state change may show in every map (an expiry instant), and none
       is of the node itself or of the addresses other nodes report it at
   and for no peer in the map: its live state, or what others see of it, changed since that count,
       or it is observed elsewhere since that snapshot because of a commit
```

**Maps are built only for a change that can show in them (v0.5.18; for commits changed in v0.5.19;**
`master/coord/nodeapi.go:335-346,384,442-443`, `master/coord/coord.go:100-111,641-731`,
`master/coord/limits.go:234-237,256-266`, `master/coord/mesh.go:233-420`,
`master/coord/maprows.go:101-145`**).** Every commit and every change of any node's live state still
wakes every waiting sync. A woken sync then asks whether anything that changed can be in its node's
map; if not, it keeps waiting without building anything, and takes no "sync map" token.

*Live state.* Each change records which nodes it shows in: the node whose report changed, and the
peers it reports at another address than before (its `observed` list; a change in the order counts).
It builds the maps of those nodes and the maps that have one of them as a peer. Who a node's peers
are follows from the store and the clock alone, so a change of live state can't add a peer to a map.

*Commits.* Up to v0.5.18 every commit had every waiting sync build its node's map. Now the coordinator
compares the rows maps are made from, before the commit and after it:

| What the commit changed | Whose maps are built |
|---|---|
| nothing that a map or a rule reads: a node's certificates (a renewal, the first use of the renewed one, a service certificate), which key last approved something for a node, the address a tranche handed out last, a tombstone | nobody's |
| the rows of at most 32 nodes in anything else (a node enrolled, its key expiry moved, made an exit node, …), and nothing of the last line | those of these nodes, and of every node that has or had one of them as a peer (and, to be safe, of a node whose peers had not been worked out yet) or has a peer that is observed elsewhere because of it. Everybody's if one of the nodes is a relay, or an operator's DNS record stands at or under its name |
| the rows of more than 32 nodes | everybody's |
| users, groups, tranches (but for the address handed out last), rules, pinholes, routes, DNS records or settings, relay records, the list of revoked certificates (renaming, moving, suspending or deleting a node changes it as a rule), the deployment's or the host's settings, the coordinator's keys (a new ticket key) | everybody's |

An expiry instant (a pinhole, a route's review date, a node key) builds everybody's too, and so does
the first wake after a certificate on the revoked list, or a tombstone, has run out. When in doubt the
answer is no, and the map is built and compared as before: it is still sent only if it differs.

**In which form a map goes out (v0.5.19;** `master/coord/mapdelta.go:16-144,171-194`**).** Which maps are kept
for a node, for how long, and when the answer is worth sending as changes is in §5.8.4. It is decided after
everything above: a map is built, compared, paced and signed in the same way whatever form it then takes, and
`base` has no part in whether one is sent. A replacement coordinator MAY keep no maps and send every one
whole. **Changed in v0.5.22:** changes go out only in answer to a request whose own `caps` list `map-delta`,
whatever the requests before it listed (`master/coord/nodeapi.go:268-270,444-447`); up to v0.5.21 a `map_hash`
alone was enough. A client MUST list `map-delta` wherever it sends `map_hash` (§5.1.1), as before; one that
names a map and doesn't list it gets the map whole.

**What a client may rely on, and what it may not.** None of this changes what a node is sent: the
same maps are sent on the same occasions as when every wake built every map. A client MAY rely on
being sent a map whenever the content of its map changes (a peer's endpoints, ports, `instance` or
version; policy; a peer added or gone; a revocation; a new ticket key) and on the lease refresh at
half the lease; it MUST NOT expect a 200 for a change that leaves its map as it is, and MUST take
204 after the long poll as the ordinary answer of an idle mesh. It MUST NOT infer from the timing of
200s and 204s what other nodes do. The time from a change to the map that carries it is not
specified; upstream adds the change debounce (500 ms) and the per-node pacing above.

- **What a node is sent.** The coordinator MUST send a map when the node does not hold the one
  it was last sent (`known_version` differs from the version of the map last sent, including
  `known_version = 0`, a coordinator restart, or a node restored to older state), and when the
  map built for it now differs in content from the one it holds. It SHOULD NOT send a map that
  differs only in `version`, `issued`, `lease_expires` and ticket times. A rotated relay ticket
  key (08) makes every map new, so that nodes get bundles signed with the new key
  (`master/coord/limits.go:299`).
- **Lease refresh.** A node that holds the map last sent gets it again, freshly issued, once
  that map's lease is half over (12 h before `lease_expires`), at its next wake or its next
  request, so an idle mesh never fails closed (§5.5).
- **`known_version` is compared for inequality** with the current version;
  a 200 answer's `version` is the coordinator's current version, which the node echoes next
  time. Because a version that changes nothing for the node is not sent, the node's
  `known_version` normally lags behind the coordinator's version; that is expected.
- **One sync per node.** A node's new sync request ends its previous waiting one with
  the 429 above; a client MUST NOT hold more than one sync open and MUST treat that 429 as an
  ordinary transient answer.
- **Pacing.** At most 30 maps at once and then one every
  3 s are built for one node; a request that finds no token waits inside its long-poll and may
  end in 204.
- **Resend limit.** A node that keeps saying it does not hold the map it was last
  sent (same content) is sent it once more at once, then at most once per minute. (v0.5.19) A
  request with `need_kem` after a map that named keys by hash is no such request: it is answered at
  once, with every key in full (`master/coord/nodeapi.go:385`). That map names none by hash, so asking
  a second time falls under the limit.
- **Start hold.** For the first 5 s after it starts, a coordinator makes requests
  with a non-zero `known_version` wait, so that nodes get one map after the others have
  reported in rather than one per report.
- 204 means "nothing new for this node". It carries no body.
- `LongPoll` MUST be below the client's response-header timeout (70 s upstream, §6.4);
  upstream uses 55 s and it is not configurable.
- **500** `{"error":"..."}` if building or signing the map fails (e.g. the node was
  deleted between authentication and build: `"node not found"`; or ticket signing fails).
  A failure in the store or the CA is logged and answered with the generic
  `{"error":"the coordinator could not complete this request; try again later"}`; only the
  coordinator's deliberate refusals keep their own text (`publicErr`,
  `master/coord/nodeapi.go:659-690`). The same applies to `enroll/poll` and `service-cert`
  (§8). Clients MUST NOT parse error texts (§3).

### 5.5 Map versions

- `version()` = *store state sequence* + *live-state counter*
  (`master/coord/coord.go:794-809`). The store state sequence is the sequence number of the
  last commit of the coordinator's write-ahead log that changed a *watched* table
  (`Store.Watch`, `master/store/store.go:651-662`): admin actions, enrollments, renewals,
  service certificates, touch-approved SSH certificates, …. Commits that only append to the
  audit or SSH-issuance journal — `ssh.host-cert` and `ssh.cert` without a touch — **do not**
  raise it, and neither do commits that only touch the tables
  marked unwatched: `credential` (sign counts), `session`, `reglink`, `relayusage` (relay usage
  reports), `renewal` and `restore` (13 §13.2.2). After a restart it equals the
  last such commit's sequence. The live-state counter is in memory; it starts at the coordinator's wall clock in **Unix milliseconds** when the process starts
  (`master/coord/coord.go:234-237`), so in practice versions keep growing across restarts (the
  new start value exceeds the old one by the milliseconds elapsed, which outweighs the
  live-state increments the previous process made, unless it made more than one per
  millisecond on average or the clock stepped back).
- **Expiry instants.** The live-state counter is also incremented, and every waiting
  sync, gate poll and relay sync woken, at the instant something expires by the clock alone: a
  pinhole ends, an active route reaches its review date, or an active node's keys expire
  (`master/coord/coord.go:442-477`, `core/policy/policy.go:202-228`). A replacement coordinator
  MUST send the affected nodes a new map at such an instant.
- Within one coordinator process both summands only grow, so versions are strictly
  increasing across the maps a node receives. A map's `version` is the value of `version()`
  at build time.
- The version is global, not per node; two nodes' maps of the same version are built from
  the same store state and live state.
- A client MUST treat `version` as opaque except for echoing it as `known_version`. Clients
  apply verified maps regardless of their version (no monotonicity check on `version`), but
  the upstream client refuses a map whose **`issued`** time is earlier than the `issued` of the
  map it currently applies (§5.6) (`client/daemon/sync.go:446-452`).
- **Restart behavior:** because the live-state counter starts at the clock and the long-poll
  answers any version difference, a node holding a map from before a coordinator restart
  receives the current map on its next sync (a restarted coordinator has no record of what it
  sent, so every node "lost" its map, §5.4; after the 5 s start hold). It is sent whole, because the
  restarted coordinator keeps no map to send changes to, and since v0.5.19 with most KEM keys by hash
  (§5.1.3). Versions may still go
  *down* if the coordinator's clock steps backwards across a restart; upstream coordinators
  answer anyway and clients accept the version. A replacement coordinator MUST answer whenever
  the node does not hold the map last sent to it and SHOULD keep versions increasing across
  restarts.
- **Idle lease.** The coordinator re-issues a node's map once the lease of the one it holds is
  half over (§5.4), at the node's next request or wake; an idle mesh therefore never fails
  closed. A client that still finds its lease expired (it could not reach the coordinator)
  fails closed and sends `known_version: 0` on its next poll (§6.3).

### 5.6 Response 200: `SignedNetMap` (`core/api/api.go:286-321`)

A 200 carries one signed map. Since v0.5.19 it can come in two forms, told apart by the answer's
`Content-Type` (`client/control/control.go:279-282,384-404`):

| `Content-Type` | Body | When |
|---|---|---|
| `application/json` | the whole map: a `SignedNetMap` (the table below), gzipped or not (§5.9) | any request |
| `application/vnd.subspace.map-delta` | what changed in the map the request named: two hashes, the new map's `sig`, and how to make its `payload` from the old one's (binary, never gzipped; §5.8) | only a request with a `map_hash` |

- A client that sends `map_hash` MUST look at the content type before it parses the body. The media
  type is sent exactly as written here, without parameters, and upstream compares the whole header
  value with it; everything else it takes for JSON.
- From the second form the client makes the `SignedNetMap` that the coordinator signed: `payload` byte
  for byte, and `sig`. Then it goes on **exactly** as with a map that came whole: steps 1 to 6 below,
  and storing it (§6.2). Until the signature is verified nothing in it may be used: that the hashes in
  the answer fit proves nothing about who sent it.
- If the changes don't make a map (§5.8), or if the client named none, there is no map in this
  answer. The client MUST NOT take that for a refused map; it asks again without `map_hash` (§6.1).

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `payload` | bytes | base64 (std, padded) | the UTF-8 JSON encoding of a `NetMap` (04 §8) |
| `sig` | bytes | base64 (std, padded) | the coordinator's sx1 signature over `payload` (untagged; at most 4772 bytes) |

**Signature** (sx1 everyday signature, specified in 06 §2.5):
`sig = Sign_sx1(coordinator_identity_key, context = "subspace netmap", message = payload)`,
where the context is the 15 ASCII bytes `subspace netmap` (no terminator) and `payload` is the
exact decoded byte string (no re-serialization) (`core/api/api.go:292-305`). In bytes:

- `m = SHA-512(lp("subspace-sx1 sig") ‖ lp("subspace netmap") ‖ lp(payload))` with
  `lp(x) = u32be(len(x)) ‖ x`;
- `sig = u16be(len(E)) ‖ E ‖ D`, where `E` is the ECDSA P-521 signature of `m` in ASN.1 DER
  and `D` the ML-DSA-87 signature (4627 bytes) of `m` with FIPS 204 context string
  `"subspace netmap"`.

The coordinator identity key is the sx1 signature key whose **tagged** public key (2727
bytes: u16be suite id `0x0001` ‖ P-521 uncompressed point (133) ‖ ML-DSA-87 public key (2592))
the node received as `coordinator_key` at enrollment and pinned (02, 01; `master/ca/ca.go:231-246`).

A client MUST (`client/daemon/sync.go:431-480`, `core/api/api.go:310-321`):

1. base64-decode `payload` and `sig` (or take them from §5.8, where they are plain bytes);
2. parse the pinned key as a tagged suite public key (`suite.ParsePublicKey`: the tag MUST be
   a known suite, sx1, and the rest MUST be a valid sx1 public key), and reject the map unless
   the signature verifies: `len(sig) = 2 + u16be(sig[0:2]) + 4627` exactly, the ECDSA P-521
   signature `sig[2 : 2+n]` verifies over `m` **and** the ML-DSA-87 signature `sig[2+n :]`
   verifies over `m` with context `"subspace netmap"`. Both halves MUST verify;
3. JSON-decode `payload` (unknown fields ignored);
4. reject the map unless `self.node_id` equals its own node id
   (`client/daemon/sync.go:442-445`);
5. reject the map if its `issued` is earlier than the `issued` of the map it currently applies
   (`client/daemon/sync.go:449-452`, `newerMap` at `client/daemon/sync.go:482-498`), so a
   correctly signed older map replayed within its lease cannot undo a quarantine or a
   revocation. Equal `issued` is accepted. A lease-expiry replacement map (§6.3, zero `issued`)
   never blocks a later map. **Exception:** if the held map's `issued` is more than 5 minutes
   ahead of the client's clock (it came from a coordinator whose clock ran ahead), a map whose
   `issued` is within 5 minutes of the client's clock is accepted;
6. (clients that list `kem-hash`) complete the map's KEM keys from the keys kept; if one is
   missing, neither apply nor store the map and ask again with `need_kem` (§5.1.3). This is
   not a rejection: no error is recorded and the next sync follows at once (subject to the 1 s
   gap of §6.1).

A rejected map MUST NOT be applied. (Upstream records the error
`received a network map not signed by the pinned coordinator key; ignoring it` for steps 1–4,
or for step 5 `received a network map issued <time>, older than the current one (<time>);
ignoring it (is the coordinator's clock wrong?)`, and polls again after the error backoff, §6.1.)

Example (payload and signature abbreviated):

```json
{"payload":"eyJ2ZXJzaW9uIjo0MTgyLCJpc3N1ZWQiOiIyMDI2LTExLTIwVDAzOjA0OjA1LjEyMzQ1NloiLC4uLn0=","sig":"AIsw…(about 6360 chars)…"}
```

(A P-521 DER signature is 137–139 bytes, so `sig` is normally 4766–4768 bytes and begins with
the bytes `00 89`, `00 8a` or `00 8b`; base64 `AIk`, `AIo` or `AIs`.)

### 5.7 Response summary

| Status | Body | When |
|---|---|---|
| 200 | `SignedNetMap`, or the same map as what changed in the one the request named (§5.6) | the node does not hold the map last sent to it, its content changed, or its lease is half over (§5.4); immediately or when that happens before the deadline |
| 204 | none | 55 s passed with nothing new for this node |
| 400 | error | body not valid JSON for `SyncRequest` (including empty or >1 MiB), or not received within 15 s |
| 401 | error | §2.3: no certificate, or one that is not on record for the node |
| 403 | error | caller is a relay-tranche node |
| 409 | error | renew-only certificate (§2.3 step 3) or caller not strict (owner or tranche changed) |
| 421 | error | `-node-api-mesh-only` and the request did not use the mesh SNI (§2.1) |
| 503 | error, `Retry-After: 1` | the coordinator is stopping (§5.4; new in v0.6.0) |
| 428 | error | `report_hash` names no report the coordinator holds (§5.1.2) |
| 429 | error, `Retry-After` | per-node sync rate limit (§3.1), `replaced by a newer sync from this node` (§5.4), or a second long report (§5.3; v0.6.0) |
| 500 | error | map build or signing failed |
| (TLS failure) | — | presented certificate fails handshake verification (§2.2) |

A non-active (quarantined, disabled, owner-suspended or key-expired) node is **not**
refused: it gets 200 with a map whose `quarantined` is `true` and which has no peers,
relays or tickets (04 §7.3). Its sync still updates its live state (without waking anyone,
§5.3 step 5).

### 5.8 Maps as changes: `map-delta` (new in v0.5.19)

Most of a network map is the one before it. A client that lists the sync capability **`map-delta`**
and names a map it has at hand in `map_hash` may be sent what changed in that map in place of the
whole one. This is a way of carrying a map, not another kind of map: what the client makes of the
answer is the `SignedNetMap` of §5.6, byte for byte, and everything §5.6 requires of a map is
required of it. Source: `core/api/mapdelta.go`, `core/delta/delta.go`, `master/coord/mapdelta.go`,
`client/control/control.go:367-496`.

**Optional, for both sides.** A client that doesn't list it gets whole maps, as before. A
coordinator that has it lists `map-delta` in `Subspace-Sync-Caps`
(`master/coord/nodeapi.go:200-202`); one that doesn't (v0.5.18 and older) ignores the name and the
field `map_hash`, and always answers with a whole map. So a client MAY list the capability and send
`map_hash` to any coordinator, without looking at `Subspace-Sync-Caps` first, as upstream does.

#### 5.8.1 The request

- `caps` contains `map-delta` (in a request that sends the report by its hash, §5.1.2, too: `caps`
  is sent in both). A request that doesn't list it MUST NOT carry `map_hash`; if it does all the same, the
  coordinator sends the map whole (since v0.5.22, `master/coord/nodeapi.go:444-447`). A coordinator MUST NOT answer
  with changes unless the request it answers lists the capability.
- `map_hash`: standard base64 of `SHA-256(payload)`, 32 bytes, where `payload` is the decoded
  `payload` of a `SignedNetMap` this node took, exactly as it was signed
  (`core/api/mapdelta.go:49-53`). Omitted when no map is named. A client sends it in **every** sync:
  a request without it makes the coordinator forget the maps it kept of the node (§5.8.4). A value
  of another length is no error; it matches no map.
- `map_hash` is **not part of the report**: like `known_version`, `report_hash` and `need_kem` it is
  cleared before the report's hash is computed (`core/api/api.go:249-257`, §5.1.2).

**Which map a client names** (`client/daemon/daemon.go:388-395,652-677`,
`client/daemon/sync.go:342-345,453-462`). The last map it took from the coordinator or read from its
state at the start, provided that

1. it verified it (steps 1 to 5 of §5.6; of the stored map at the start, the signature, §6.2) and
2. it holds the ML-KEM key of **every** peer in it (step 6). A client MUST NOT name a map of which
   it lacks a key: the coordinator takes the name as the word that the node has them, and names them
   by hash in the next map.

The map named is the one **received**, whole. A peer that the client leaves out because its keys
changed (04 §10.2) is in it, and the client keeps the key the map gives for that peer like any
other. The keys a client keeps (§5.1.3), like the payload, belong to the map it last **took**:
applying a closed form (§6.3) takes no map, and neither forgets keys nor changes what is named.

It names that map also when it is no longer in force: when its lease has run out or the coordinator
refused the node, the client goes by its closed form with `known_version` 0 (§6.3), and still names
the map it was made from. `map_hash` stands for bytes the next map can be made from; it does not say
that the map is in force. A map that was refused (a bad signature, an older `issued`, a missing key)
never becomes the one named. The client must keep the signed payload byte for byte for this: a map
parsed and encoded again has another hash.

#### 5.8.2 The answer

Status 200 in both cases; the **`Content-Type`** says which it is:

| `Content-Type` | Body |
|---|---|
| `application/json` | a whole `SignedNetMap` (§5.6), possibly gzip-encoded (§5.9) |
| `application/vnd.subspace.map-delta` | the changes, below; never compressed |

A coordinator MUST send exactly that string, without parameters; upstream's client compares it byte
for byte, and takes an answer of any other type for JSON. Body (`core/api/mapdelta.go:33-66`):

| Size | Field |
|---|---|
| 32 | `from`: SHA-256 of the payload the changes are to: the `map_hash` of the request |
| 32 | `to`: SHA-256 of the payload they make |
| 1–10 | `n`: uvarint, the length of the signature (2 bytes for an sx1 signature) |
| n | the signature over the payload they make (`sig` of §5.6, raw bytes) |
| rest | the change, then 0 to 255 zero bytes |

A **uvarint** is an unsigned LEB128 number: seven bits per byte, the least significant group first,
the high bit set in every byte but the last (Go `encoding/binary`). One written longer than it needs
to be (`80 00` for 0) is valid.

The **change** is a sequence of steps that build the new payload from left to right. Each step is

```
uvarint n    n bytes            append these n bytes
uvarint m    [uvarint offset]   append m bytes of the OLD payload, from offset on; offset is there only if m > 0
```

`offset` is absolute, from the start of the old payload; steps may copy from any place, in any
order, more than once. The body may end after the `n` bytes of a step (the last step then has no
copy). So a zero byte where a step begins, followed by another or by the end, is a step that does
nothing: the **padding**, a random number from 0 to 255 of zero bytes that the coordinator appends
so that the length of an answer says little of what is in it (`core/api/mappad.go`). After a last
step that has no copy, the first of them is read as that step's `m` = 0, which comes to the same. A
coordinator SHOULD append them; a client MUST accept any number of them and MUST NOT count on there
being any.

**Applying** (`core/delta/delta.go:136-178`): with `out` empty and `rest` the bytes after the signature,

```
while rest is not empty:
    n = uvarint(rest)          malformed if cut short, longer than 10 bytes, or > 2^31 − 1
    if n > len(rest):          malformed
    if len(out) + n > max:     too long
    out += rest[:n]; rest = rest[n:]
    if rest is empty: stop
    m = uvarint(rest)          malformed as above
    if m == 0: continue
    offset = uvarint(rest)     malformed as above
    if offset > len(old) or m > len(old) − offset:   malformed
    if len(out) + m > max:     too long
    out += old[offset : offset + m]
```

#### 5.8.3 What the client checks

A client MUST, in this order (`core/api/mapdelta.go:68-93`, `client/control/control.go:384-404`):

1. treat an answer of this type to a request that named no map as one that doesn't fit;
2. refuse a body shorter than 64 bytes, or whose `from` is not the hash of the payload it named;
3. refuse a signature length that is malformed or longer than what follows;
4. apply the change with a bound on the result (`max`, upstream 64 MiB, the bound of any answer) and
   refuse any error;
5. compute SHA-256 of the result and refuse it unless it equals `to`;
6. go on with `payload` = the result and `sig` = the signature exactly as with a whole map:
   **every** step of §5.6, signature first. Steps 1 to 5 above check that the bytes were put
   together as meant; none of them says the map is the coordinator's. Nothing in the result may be
   used before the signature is verified.

**Fallback.** When steps 1 to 5 fail, that says nothing about the map. The client then (§6.1 has the
same in the loop):

- MUST ask for the map whole, and SHOULD do so **at once**, in the same turn of its loop, the 1 s
  between syncs notwithstanding: the same request without `map_hash`. `known_version`, `need_kem`
  and `caps` stay as they are; `map-delta` stays listed, so that the report and its hash don't
  change;
- counts the report of the first request as **accepted** (§5.1.2): it was answered 200, only the map
  in the answer could not be read (`client/control/control.go:467-478`). The second request may
  therefore already carry the report by its hash;
- SHOULD name no map for a while, upstream **1 hour** (`deltaRetry`,
  `client/control/control.go:55-57,433-457`; kept in memory with the control client, §6.1), so a
  pair of implementations that disagree about the format doesn't pay for two requests at every map.

What the second request is answered with is treated as the answer to any sync: a whole map as a
rule; a 204 if the coordinator had sent this same map twice already and its limit of one repeat per
minute holds (§5.4); a 428 as in §5.1.2. If it too is of the media type for changes, which no
coordinator should send, that is a failed sync (backoff, §6.1), not a reason to ask a third time.

An answer 200 that is neither, one whose body is not the JSON it should be, is a failed sync as
well: backoff, and the report is **not** taken as accepted. Upstream names the map again the next
time. A client SHOULD leave `map_hash` out for the same hour then too: something on the way may have
changed the `Content-Type`.

A map that was put together correctly and then fails §5.6 (signature, node id, `issued`) is a
rejected map like any other: the error backoff of §6.1 applies, not this fallback.

After it took a map that came as changes, the client stores the whole `SignedNetMap` (payload and
signature) as it would have stored one that came whole; the state file does not show the difference
(12 §12.5.1).

#### 5.8.4 What the coordinator does

- It keeps, in memory only and only for nodes that list `map-delta`, at most **two** maps per node:
  the one the node's last request named, and the last one sent since (which of the two arrived is
  known only when the node asks again). At each sync it looks for the map `map_hash` names among the
  two and **forgets the others**; a request that names none forgets both
  (`master/coord/mapdelta.go:16-120`, `master/coord/nodeapi.go:268-270`).
- All payloads kept together take at most **64 MiB**. Without room for a new one, the maps of nodes
  that were sent nothing for 24 hours go first; if that is not enough, the new one isn't kept. After
  a restart there are none.
- If it holds the map named, the request lists `map-delta`, and a new map is due (§5.4), it makes the change,
  and sends it if the body of §5.8.2, padding included, less the `n` bytes of the signature is shorter than
  three quarters of the new payload; otherwise, and whenever it doesn't hold the map named, it sends the map
  whole (`master/coord/mapdelta.go:171-194`). A client MUST therefore be ready for either at every sync.
- The map itself is built, and signed, as if it went out whole: the same content, the same rules for
  when one is due. Which ML-KEM keys it names by hash follows from the map named (§5.1.3).
- How the coordinator finds the copies is its own business: any change that makes the right payload
  is valid. The vectors contain one made by upstream and one written by hand.

Test vectors: [`vectors/mapdelta/`](vectors/mapdelta/): two small signed maps, the hash, a change
with every kind of step, padding, and bodies that must be refused.

### 5.9 Compressed answers (new in v0.5.19)

Three kinds of answer of the node API are gzip-encoded for a caller that accepts it: a **whole
network map** (this endpoint), a gate's configuration (`POST /api/v1/node/gate`, 11 §2) and a
relay's configuration (`POST /api/v1/relay/sync`, 08). Source: `master/coord/gzip.go`; its callers
are `master/coord/mapdelta.go:180`, `master/coord/gate.go:110` and `master/coord/relay.go:417`.

- **When.** The request's `Accept-Encoding` lists `gzip` (compared without case; not with a q-value
  written `0`, `0.0`, `0.00` or `0.000`) **and** the JSON is 1024 bytes long or more. Otherwise the
  JSON goes out plain, as before. `*` alone does not count.
- **How.** `Content-Encoding: gzip`, `Content-Type: application/json`, one gzip member (RFC 1952).
  Its header carries a **comment** of 0 to 255 spaces, a random number: padding, so that the length
  says little of the content. A decoder MUST skip a header comment (`FCOMMENT`), as RFC 1952
  requires; common libraries do. Like the zero bytes of §5.8.2, a coordinator SHOULD write one and a
  client MUST NOT count on it.
- **No `Vary`** header: these are answers to `POST`.
- The decoded body is the same JSON as that of the uncompressed answer, but for the line feed that
  ends the uncompressed one.

**Client.** A client MAY ask for gzip. One that sends `Accept-Encoding: gzip`, or whose HTTP library
adds it, MUST decode the body before parsing it, and MUST bound the **decoded** size, not only the
bytes received (upstream: 64 MiB for any answer, counted after decoding: Go's transport adds the
header and undoes the encoding by itself; `client/control/control.go:61-64,207-220`). A client whose
HTTP library neither adds the header nor decodes gets plain JSON and needs to do nothing.

**Never compressed** are all other answers in JSON: enrollment (they carry the device code and the
node's certificate), renewals, SSH certificates (the window token), service certificates, the
release manifest, renames, errors; and the answers of §5.8 with changes. A coordinator MUST NOT
compress an answer that carries a secret next to content a caller can influence. The three that are
compressed hold public keys, names, addresses, serials and relay tickets; a ticket is no secret in
this sense, since only the node it names can use it (07 §5.3; `master/coord/gzip.go:16-23`). Whoever
adds a field to one of them has to keep it that way. Release **files** have a gzip form of their own
(10 §4.2).

### 5.10 The mesh's time (new in v0.5.21; changed in v0.5.22)

Some messages between two nodes carry the time they were made at, and the receiver holds that time
against its own clock and against the last one it took. From v0.5.21 on the upstream client dates
these messages, and checks its peers', by the **coordinator's clock** instead of its own system's,
so that a node whose clock is wrong keeps its connections. It learns that time from the `Date`
header of the coordinator's answers; upstream calls it the mesh's time
(`client/meshtime/meshtime.go:3-32`). No message, field, header or capability is new, and nothing
tells a peer which clock a node goes by. What binds a client built elsewhere is at the end of this
section. **Changed in v0.5.22:** what the client does with an answer that took long, and with several long
steps; when it first asks; and what it saves for the next start.

**What goes by it**, both where a node makes the message and where it checks a peer's:

| Message | What it carries | Where |
|---|---|---|
| InitAuth of the key exchange | Unix time in nanoseconds | [06 §3.4](06-suite-and-keyx.md), 06 §7.5 (`client/daemon/wiring.go:428`) |
| WireGuard handshake initiation, **userspace datapath only** | a TAI64N timestamp | [05 §2.5](05-datapath.md) (`client/daemon/wiring.go:89`) |
| Punch2 | Unix time in milliseconds, and a tag made with the hour | [07 §3.14](07-relay-protocol.md), 07 §10.1 (`client/daemon/wiring.go:310`) |
| punch call | Unix time in milliseconds | 07 §3.15, 07 §10.2 (the same) |

**What stays on the clocks it was on:** every age (PSKs, sessions, retries, budgets: 06 §7.1), the
lease of a map (§6.3), certificates (TLS, the first contact with the coordinator included, and SSH),
and everything the coordinator and the relays judge by the time. Kernel WireGuard dates its own
handshakes by the system's clock. So a node still needs its system's clock synchronized.

**The coordinator's part.** A coordinator MUST put a correct `Date` header (RFC 9110 §6.6.1, whole
seconds) on every answer of the node API and of `/healthz`, whatever the status. The date MUST be of
a moment between the arrival of the request and the departure of the answer, never one kept from
before. The clock of its host MUST be synchronized: the nodes of the network go by it. Upstream does
nothing for the header itself: Go's `net/http` sets it, over HTTP/1.1 and HTTP/2, when the answer's
headers are written, and no handler of the coordinator's sets or removes it. A coordinator MUST also
answer `HEAD /healthz` without holding it (within about 2 s, also when it is unwell), without a
credential and under either SNI (§2.1; upstream registers `GET /healthz`, which takes `HEAD` as well,
`master/web/web.go:207,340-358`). Its status
is 200, or 503 while the coordinator is unwell; for the time either will do.

**What one answer says.** The coordinator dated its answer after the request had left the node and
before the answer came, and the date is cut to a second. So when the answer's headers arrive, the
coordinator's clock shows a time in the interval

```
lo = date                        date = the answer's Date header
hi = date + 1 s + (got − sent)   sent = when the request was sent, got = when the answer's headers came,
                                 both by a clock that can't be set and that counts sleep
```

An answer that was held up, on the way or because it is a long-poll's, only makes the interval
wider. The upstream client reads the header of every answer to a request it makes with an enrolled
node's control client, refusals and errors included, but not of release file downloads and not
during enrollment (`client/control/control.go:222-234`, `client/daemon/sync.go:105-109`). It follows
no redirect (v0.5.22; `client/control/control.go:149,157-160`): a 3xx is the answer, an error, and
its date counts like any other's. The date thus always comes over a connection that the pinned mesh
root authenticates (§2.1), from the coordinator the client was told to ask.

**When the time kept moves** (`Answered`, `client/meshtime/meshtime.go:175-252`). The client keeps a
time, the moment it was taken at, and how far wrong it may be. It moves the time only if it is
outside the interval, and then to the nearer end:

```
on an answer (sent, got, date):
    if date is before 2025-01-01T00:00:00Z, or not before 2200-01-01T00:00:00Z:  ignore the answer
    if the time kept was taken after got:  ignore the answer        # a later one was handled first
    got  = now;  lo, hi as above;  width = hi − lo
    kept = the time kept, carried on to now;  if there is none, the system's clock
    t    = kept if lo ≤ kept ≤ hi, else the nearer of lo and hi
    off  = width;  slow = width > 20 s
    if a time was kept:
        known = how far wrong it may have been when taken + (time since then) / 5000
        if |t − kept| ≤ known:            off = min(width, known)       # the clocks drifted, no more
        elif slow:                        doubt = true;  stop           # the time has to be asked for (below)
        elif lo or hi is more than 2 min from kept, and the step is not believed (below):
                                          doubt = false;  stop
    drop the claims (below) that are more than 2 min outside the interval
    if not slow:  drop all claims;  doubt = false
    keep t, taken now, wrong by at most off
```

An answer that is **slow** (an interval wider than 20 s) agrees with almost any time. So it settles
nothing (changed in v0.5.22): one that disagrees with the time kept only has the client ask, and one
that agrees with it ends neither the doubt nor what the coordinator said before of a long step,
unless the interval rules that out too.

The first answer is thus taken whatever it says. If it is more than 30 s off the system's clock, the
client logs that the node's clock is wrong.

**A step of more than 2 minutes** is not taken at once. 2 minutes is how far apart two nodes' times
may be for the messages above, so a node that followed a jump of the coordinator's clock at once
would be parted from the peers that had not heard of it yet. The step is believed
(`client/meshtime/meshtime.go:254-280`):

- at once, if the node's **own system clock** is within 2 minutes of the interval: then it is the
  time kept that is wrong (a virtual machine that was paused, say);
- or once the coordinator has said the same for **10 minutes**. The client keeps each long step it was
  told of and did not take as a **claim**: a moment, and the time the coordinator gave for it. An
  answer that is not slow and tells of a long step first drops the claims that, carried on to now, are
  more than 2 minutes outside its interval. If one of the others is 10 minutes old or more, the step
  is taken, to the time of this answer. If not, the answer becomes a claim itself, unless there is one
  within 20 s of its interval. So a coordinator's clock that is set a second time while the client
  waits, by up to 2 minutes, doesn't start the 10 minutes over, and one that is set further does. An
  answer that is not slow and fits the time kept, or whose step is taken, drops all claims.

Until then the client goes on with the time it has, and logs a warning, at most once an hour.

**Steps of up to 2 minutes** are taken as they come. If those of the last 10 minutes add up to more
than 2 minutes, whatever their direction, the client says so in its log, at most once an hour
(v0.5.22; `client/meshtime/meshtime.go:235-252`), and goes by the coordinator all the same.

**Between answers** the time runs on by the clocks nothing can set: the monotonic clock and, for the
time asleep, the boot clock (`Lasted`, `core/wireguard/noise.go:78-94`; the clocks are those of 06
§7.1). Setting the system's clock doesn't move it, and a sleep is counted in full. Where upstream
reads no boot clock (on systems other than Linux and macOS) the difference of the system's clock
counts if it is the larger one, so there a clock set forward moves the time kept until the next
answer.

**Asking for it.** An idle node's syncs are long-polls, whose intervals are some 56 s wide. When the
time is **vague**, the client therefore sends `HEAD /healthz` to the coordinator, with the same
control client and so under the mesh SNI (`Vague`, `client/meshtime/meshtime.go:159-173`;
`client/control/control.go:236-249`). Vague means that there was no answer yet; that the system
slept more than 1 s since the time was taken; that a slow answer showed the coordinator's clock to
have been set (`doubt`); or that the time may be more than 10 s wrong, which after a quick answer
takes about 12 hours. The client looks at the start of each sync. **When its tunnel starts** it asks
**at once**, beside the first sync (changed in v0.5.22): its first messages to peers are dated within
that moment. At every later sync it waits **2 s**, by when a sync that is no long-poll has been
answered, and asks if the time is still vague. It asks once per sync, never twice at a time, and
waits 10 s at most for the answer (`client/daemon/sync.go:47-51,119-146,326-327`). So an idle node
asks once after it starts, once after a sleep, and otherwise about twice a day. Only an answer that is
not slow ends the doubt, also if its step is not taken yet; the next long-poll's answer brings it
back. So while a step waits for its 10 minutes, an idle node asks at every sync
(`client/meshtime/meshtime.go:204-228`).

**Before the first answer, and over a restart** (`client/meshtime/file.go:12-52`,
`client/daemon/daemon.go:207-208,255-258`). When the daemon stops, after its session has ended, it
writes the time to the file `meshtime` in its state directory (one line, RFC 3339 in UTC with up to
nine decimals, mode 0600, written beside and renamed), but only a time that the coordinator told it
**in this run** (changed in v0.5.22): neither the system's clock nor a time carried over from the run
before, which nobody has confirmed since. The next start reads the file and **removes it**, so a saved
time counts for one start. Until the first answer, the time is then the system's clock or that of the
file and what has passed since the start, **whichever is later**: peers have taken messages dated up
to about the time in the file and refuse earlier ones, which is what a system's clock that is behind
would give. A file that is missing, can't be read or holds a date outside the range above is ignored.
A daemon that is killed, that ends before the coordinator's first answer, or that runs itself anew
after an update (`client/daemon/update.go:341-368`) leaves no file; the next one begins with the
system's clock, and asks at once.

**Times that are no times.** What goes into a message is counted since 1970 and never wraps around:
a clock before 1970 gives 0, and one past the largest signed 64-bit number of nanoseconds (in the
year 2262) gives that number (`client/meshtime/meshtime.go:288-302`). Two times are compared by
their unsigned difference (`client/meshtime/meshtime.go:317-319`). A sender's next value is the time
now, or the last value it sent plus one if that is later; only when the last one is more than **2
min 10 s** ahead of now is it left behind (`Next`, `client/meshtime/meshtime.go:304-315`;
WireGuard's timestamps have a rule of their own, 05 §2.5). What each receiver refuses is in the
chapters of the table.

| Constant | Value | Source |
|---|---|---|
| longest step taken at once, and how far a claim may be outside an answer's interval (`MaxStep`) | 2 min | `client/meshtime/meshtime.go:53` |
| how long the coordinator must repeat a longer one (`stepAfter`) | 10 min | `client/meshtime/meshtime.go:54` |
| uncertainty beyond which the time is vague (`vague`) | 10 s | `client/meshtime/meshtime.go:59` |
| growth of the uncertainty (`driftPart`) | 1/5000 of the time gone by (200 ppm) | `client/meshtime/meshtime.go:60` |
| widest interval that may correct more than drift, or settle anything; how near an answer a claim must be to stand for it (`exact`) | 20 s | `client/meshtime/meshtime.go:63` |
| a step not taken, and short steps that add up, are each logged at most (`logEvery`) | once an hour | `client/meshtime/meshtime.go:65` |
| difference to the system's clock logged at the first answer (`worthSaying`) | more than 30 s | `client/meshtime/meshtime.go:68` |
| dates taken (`earliest`, `latest`) | from 2025-01-01 to before 2200-01-01, UTC | `client/meshtime/meshtime.go:71-77` |
| wait before asking (`askAfter`; none when the tunnel starts) / for the answer (`askTimeout`) | 2 s / 10 s | `client/daemon/sync.go:47-51` |
| a sender's last value is left behind when it is further ahead than | 2 min 10 s | `client/pq/auth.go:269-272`, `client/relaynet/magicsock.go:178-183` |

**A client built elsewhere** SHOULD date and check the messages of the table by the coordinator's
clock. This much is enough:

1. For every answer that came over a connection authenticated by the pinned mesh root (§2.1), note
   when its request was sent and when its headers came, by a clock that can't be set and that counts
   sleep (`CLOCK_BOOTTIME` on Linux and Android, `mach_continuous_time` on Apple's systems, the
   interrupt time on Windows). Leave out answers that took more than 10 s, those without a readable
   `Date`, and dates before 2025 or from 2200 on.
2. Compute `lo` and `hi` as above. With no time kept yet, begin with the system's clock. If that
   time is outside `[lo, hi]`, set it to the nearer end; otherwise leave it. Keep a pair: the time,
   and the reading of the clock of step 1 at that moment.
3. The time now is the time kept plus what the clock of step 1 has gone on by since. Don't compute
   it from the system's clock.
4. After the first answer, don't take a step of more than 2 minutes unless the system's clock is
   within 2 minutes of the interval or the coordinator's answers have said the same, to within 2
   minutes, for 10 minutes. The answers that step 1 leaves out don't count: they neither end those
   10 minutes nor make up for an answer.
5. Send `HEAD /healthz` if step 1 has had no answer to use since the start, since a wake from sleep,
   or for 12 hours; if the time kept is outside the interval of an answer that step 1 left out for
   being slow; and, while a step waits for its 10 minutes (step 4), at every sync. Send it over the
   connection of the syncs, or another that the pinned root authenticates, at most once per sync: at
   once with the first sync of a tunnel, before or beside the first messages to peers, and otherwise
   not before the sync has had 2 s to be answered.
6. Go by this time where the client makes InitAuths, Punch2s and punch calls **and** where it checks
   its peers'. An answer can set this time back, so the times the client sends MUST go on growing by
   the rules of 06 §3.4 (InitAuths) and 07 §10.1 (Punch2s and calls), and times taken from a peer that
   are then ahead are treated as 06 §7.5 and 07 §10.1 say. Use it for WireGuard's initiations only if
   that WireGuard keeps their timestamps growing when its clock goes back (05 §2.5).
7. Save it when the client stops, but only if it comes from an answer of this run (a MUST): never the system's
   clock alone, nor a time that was itself saved by an earlier run (changed in v0.5.22). Where the
   system may end the process without notice, as on a phone, save it also after an answer, at most
   every few minutes. Until the first answer of the next run, use the later of the system's clock and
   the saved time plus what has passed since the start. What was saved is for one start: it MUST be
   removed when it is read.

A client MUST NOT take the time from an answer that the pinned root doesn't authenticate: one under
the public name's certificate, one to enrollment, one of another server. It SHOULD keep leases,
certificates and ages off this time, as upstream does, and SHOULD take a redirect for the answer it is
(an error) rather than follow it.

**A client that goes on with its system's clock** interoperates as before: its peers can't tell, and
while its clock is within 2 minutes of the coordinator's nothing changes for it. What changed is
what its messages are held against: at a peer on v0.5.21 or later that is no longer the peer's system
clock but the coordinator's. A client whose clock is off from the coordinator's by more than 2 minutes has its
probes and punch calls refused (07 §10.1, §10.2), and by more than an hour the first Init a peer
would take from it since that peer started (06 §7.5), also where the peer's own system clock is
wrong by the same amount. And if it is the coordinator's clock that is wrong, the client with a
right clock is the one apart from the others.

---

## 6. Client sync loop (normative for interop where marked)

Source: `client/daemon/sync.go:24-84,119-146,255-429`.

### 6.1 Loop

```
backoff := 0; reject := 0; need_kem := false; wait := 0; hold := false
while the tunnel is up:
    sleep `wait` if one was set below. A resync request (§6.5) ends the sleep at once,
        unless hold is set (the wait follows a failure): then only a change of network
        (a kick, §6.5) ends it early, and only if kickEnds is set
    wait := 0; hold := false
    wait for a renewal that is under way (§7.1), then take the current control client
    known := current map's version, or 0 if none (also while failed closed, §6.3)
    held  := the last map taken, or the stored map this run started from; none before the first
             (v0.5.19; it stays when the map in force is given up, §6.3)
    POST /api/v1/node/sync — full report, or its hash (§5.1.2); map_hash = SHA-256 of held's
        payload, unless there is none or now < whole_until; cancellable, see §6.5
    428 to a report by hash → in the same sync the same request with the full report; what
        follows is about that answer                                                # §5.1.2
    200 whose changes make no map of held (§5.8) → whole_until := now + 1 h, and in the same
        sync ask once more, without map_hash; what follows is about that answer      # v0.5.19
    cancelled for a resync → loop at once (no 1 s gap)
    200 → verify (5.6 steps 1–4) and check order (5.6 step 5);
          on verify failure or older map: record error, FAIL(answered)
          keys missing (5.6 step 6): need_kem := true (if it already was: record error,
              FAIL(answered))
          otherwise need_kem := false; backoff := 0; reject := 0;
              apply (04 §12), held := this map, persist the SignedNetMap and the kept KEM keys
    204 → clear the recorded sync error; reject := 0;
          if the answer came in under 5 s (the coordinator did not hold the poll):
              FAIL(answered)
          else backoff := 0
    409 → POST /api/v1/node/renew (§7); on failure FAIL(the renewal's error), record it
    401 → fail closed (§6.3: the closed form of the held map, at once); make a new control
          client from the certificate in the state file;
          if that certificate is another one than the one refused (a renewal finished while
              the sync was on its way): sync again, once, without a wait of its own;
          else reject := jittered(reject, 30 s, 15 min);
               wait := max(reject, Retry-After of the 401); hold := true; kickEnds := true;
               record "the coordinator refuses this node's certificate (...) ..."
    anything else (network error, TLS failure, 400, 403, 421, a 428 to a full report, 429,
          500, a 200 that can't be read, an answer over 64 MiB) → FAIL(err),
          record "sync: <error>"
    in every case: if less than 1 s has passed since this sync started, and wait is
          shorter than the rest of that second, wait := the rest of it (not after a
          resync cut)

FAIL(err): backoff := jittered(backoff, 1 s, 60 s)
           wait := max(backoff, Retry-After of err's answer, if any)
           hold := true
           kickEnds := err is not an HTTP answer (no answer from the coordinator at all)

jittered(prev, lo, hi) := lo                                   if min(3·max(prev, lo), hi) ≤ lo
                        := uniform random in [lo, min(3·max(prev, lo), hi)]   otherwise
```

(`jittered`: "decorrelated jitter", `client/daemon/sync.go:73-84`; `Retry-After` as read in
§3.1, at most 2 hours; `FAIL` is `failed`, `client/daemon/sync.go:278-289`; the wait and its
`hold` at `client/daemon/sync.go:290-316`.)

- **The time (v0.5.21).** Beside the loop, the upstream client takes the mesh's time from the `Date` of every
  answer, and at the start of a sync, if it isn't sure of that time, it asks for it with `HEAD /healthz`, 2 s
  after the sync began (for the first sync of a session at once, since v0.5.22) and on the same control client
  (`client/daemon/sync.go:119-146,276,326-327`; §5.10). The sync doesn't wait for that request, and its
  failure is neither a failure of the sync nor a reason to back off. A client that keeps the mesh's time
  SHOULD do it this way.

- A client MUST fail closed on 401 (remove all peers and stop using relays). It MUST NOT
  keep polling with the rejected certificate in a tight loop. The upstream client does not
  stop its sync loop on 401: it keeps asking, after a jittered wait from 30 s growing to at
  most 15 minutes, for as long as the tunnel is up, because what went wrong may be put right
  on the coordinator (a restore, an admin action). A client MAY instead stop until restarted;
  it MUST NOT re-enroll by itself.
- A client MUST back off on errors, and the wait MUST grow with consecutive failures and
  SHOULD be randomized: nodes that failed together (a coordinator restarting, every node
  behind one address) otherwise come back in lockstep, which the coordinator's pending
  connection pool (§2.1) punishes. Upstream: decorrelated jitter from 1 s up to 60 s, as above.
- A client MUST wait at least as long as a `Retry-After` on the answer asks, and MUST NOT let
  a resync request (§6.5: a renewal, a port change) cut a wait that follows a failure short.
  Only a change of network may end it early, and only when the failure got no answer from the
  coordinator at all (or was a 401). (Upstream once skipped the wait for every resync; a
  rate-limited renewal then made the loop ask many times a second.)
- A client MUST NOT start syncs less than 1 s apart, whatever the answers (`syncGap`), except after a
  sync it cut short itself for a resync (§6.5). The gap is between syncs: the repeats inside one sync,
  with the full report after a 428 and without `map_hash` after changes that don't fit, are made at
  once. Each happens at most once for one way of asking, so a sync takes at most four requests: by
  hash and in full while it names a map, and the same without naming one. And a client
  SHOULD treat a 204 that arrives within 5 s as a failure for backoff purposes (a coordinator
  or middlebox that answers 204 at once otherwise makes the loop spin).
- After a 200 or a held 204 the next poll starts immediately (subject to the 1 s gap).
- **Which map a client names (v0.5.19;** `client/daemon/sync.go:339-345,460-462`,
  `client/daemon/daemon.go:388-395,666-668`, `client/control/control.go:406-457`**).** In `map_hash` a
  client MUST name only a map whose `payload` it has byte for byte as it was signed, whose signature it
  has verified, and of whose peers it keeps every KEM key (§5.1.3). It SHOULD name the last map it
  took, also while `known_version` is 0. A map it refused (§5.6 steps 2 to 5) or could not complete
  (step 6) is not one it took: the one before stays the one it names.
- **When the changes don't fit.** The client MUST ask for the map whole, without `map_hash`, and SHOULD
  do so at once, in the same sync. It is no failure: nothing is recorded, no backoff starts, and the
  report counts as taken (§5.1.2). It SHOULD then name no map for a while, so that whatever is wrong
  does not cost a second request every time: upstream for **1 hour** (`deltaRetry`,
  `client/control/control.go:55-57,448-455`), kept in memory with the control client, so a new control
  client (a restart, a renewal, a change of network, a 401) names one again.
- The upstream client logs the same sync error at most once per 5 minutes (the repeats are
  counted and logged with the next line) and logs each wait as `again_in`
  (`client/daemon/sync.go:191-219`). Informative.

**Interop notes:**

- On a map that fails verification, or a correctly signed map that is *older* than the
  applied one (§5.6 step 5), the client backs off like any failure. The older-map case arises
  when the coordinator's clock went backwards (e.g. restarted with a wrong clock, or a
  replacement coordinator restored on a host whose clock is behind): every node holding a map
  `issued` later than the coordinator's current time refuses each new map until the
  coordinator's clock passes that `issued` or the node's lease expires (≤ 24 h; the
  lease-expiry replacement map of §6.3 has a zero `issued`, so the next map is accepted).
  Coordinators MUST keep `issued` monotonic across restarts in practice (a correct clock
  suffices). A clock that ran *ahead* and was corrected is recovered from at once (§5.6 step 5
  exception).
- A 428 is handled inside one sync: the upstream control client repeats the request with the
  full report at once (`client/control/control.go:479-495`).
- A 429 `replaced by a newer sync` can only reach a client that had two syncs open; the
  upstream client cancels its outstanding request before it sends the next.

### 6.2 Persistence and restart

- After applying a verified map the client persists the `SignedNetMap` as it was signed (not the
  decoded map; it may name KEM keys by hash) and, beside it, the KEM keys it keeps
  (`client/daemon/sync.go:459-479`; layout in 12). A map that came as changes is stored whole, as it
  was made from them, never as the changes. Nothing else is stored for §5.8: the hash of the stored
  payload is the first `map_hash` of the next run.
- When the tunnel comes up, the client re-verifies the persisted map against the pinned
  key, completes its KEM keys from the stored ones, and applies it immediately, before
  contacting the coordinator; its version becomes the first `known_version` and its `issued`
  the floor for §5.6 step 5 (`client/daemon/daemon.go:642-677`, `client/daemon/wiring.go:245-246`).
  (This path does not re-check `self.node_id`.) A stored map whose lease has expired, or one
  that names a key by hash that is not stored with it, is applied in its **closed form**
  (§6.3) instead of being ignored: the node has its address,
  mesh ranges and DNS setup but no peers, and its first sync has `known_version: 0`. The two differ in
  what else that sync says (v0.5.19): a map that is only past its lease is still named in `map_hash`, so
  the answer may come as changes and with keys by hash; a map that lacks a key is not named at all,
  and the coordinator answers with every key.

### 6.3 Lease enforcement (fail closed)

- `lease_expires` = `issued` + `NetMapLeaseValid` (24 h) (`core/api/api.go:51`,
  `master/coord/netmap.go:139`).
- A client MUST NOT configure peers, relays or tickets from a map whose `lease_expires` is
  not in the future at apply time, and MUST remove all peers once the lease of the applied
  map passes (`client/daemon/apply.go:201-231,247-254`).
- **Both clocks.** The upstream client ends a lease when the wall clock reaches
  `lease_expires` **or** when as much time as the lease had left when the map was applied has
  elapsed since then (`wireguard.Elapsed`: the monotonic difference, or where the wall clock's is larger, the wall
  clock's only as far as the sleep a boot clock saw explains it (v0.5.17; 06 §7.1),
  `core/wireguard/noise.go:54-76`), whichever is first: a wall clock set back does not keep a
  lapsed lease (and with it peers the coordinator may have revoked) alive. A client SHOULD do
  the same.
- The upstream client acts at the instant the lease ends (a timer; and at once after a wake
  from sleep or a network change)
  (`client/daemon/maintain.go:47-79,135-139`, `client/daemon/netwatch.go:170-173`). It then
  applies the **closed form** of the held map (`closedMap`, `client/daemon/daemon.go:847-859`):
  `{self, lease_expires, mesh_domain, search_domains, dns_upstreams, mesh_ranges}` of the old
  map and nothing else (version 0, zero `issued`, no peers, no inbound rules, no records, no
  relays, no tickets). Consequences that are part of the observable contract:
  - the next poll sends `known_version: 0`, so any reachable coordinator answers with a
    fresh map immediately (after the currently outstanding poll returns, ≤ 55 s). (v0.5.19) It
    still names the map it had taken last in `map_hash`: that map is given up as something to go by,
    not as something the next one can be made from (`client/daemon/daemon.go:388-395`);
  - the inbound filter becomes empty (nothing new admitted);
  - mesh addresses stay routed to the tunnel (`mesh_ranges`), where they are dropped, and mesh
    names stop resolving instead of answering from the last map or falling through to the
    system's resolvers; nothing leaves in clear by another route (04 §11 and §12.6);
  - an exit node in use is no longer used (the closed form has no peers): under a held choice, the
    default, internet traffic is dropped in the tunnel, under a `--fallback` choice it goes out
    directly (04 §12.6, §12.9); and a node that is an exit stops forwarding (the
    closed form has no `exit_clients`).

  The same holds for the 401 path, which applies the closed form with `lease_expires` = now.

### 6.4 Timeouts (upstream client)

| Call | Timeout | Source |
|---|---|---|
| any JSON request: total (`http.Client.Timeout`) | 75 s (`DefaultLongPoll` + 20 s) | `client/control/control.go:149` |
| response headers (`ResponseHeaderTimeout`) | 70 s (`DefaultLongPoll` + 15 s) | `client/control/control.go:147` |
| TCP connect / TLS handshake | 30 s / 15 s | `client/control/control.go:143-146` |
| idle keep-alive connection | 90 s | `client/control/control.go:145` |
| TCP keep-alive | after 60 s idle, every 60 s, 3 probes | `client/control/control.go:41,143-144` |
| HTTP/2 health check | a ping when nothing arrived for 60 s; connection closed without an answer in 10 s | `client/control/control.go:49-50,148` |
| `enroll/start` | 15 s | `client/daemon/daemon.go:1331` |
| `enroll/poll` | until `expires_at` of the enrollment, every `interval` s, at least 1 and (v0.5.22) at most 60 (`core/api/api.go:99-103`); a poll with no answer, a 429 or a 5xx is retried after a wait doubling to 30 s, or `Retry-After` (§3.1) | `client/daemon/daemon.go:1412-1413`, `client/control/control.go:320-365` |
| `service-cert`, `ssh-cert`, `ssh-host-cert` | 20 s | `client/daemon/daemon.go:1825,1876,1891` |
| `gate` | 20 s for a plain fetch; 75 s for a long-poll | `client/daemon/gate.go:18-22` |
| `renew` | 45 s | `client/daemon/sync.go:46,530` |
| `rename` | 20 s for the call; then up to 60 s for the renewal that follows it (whose own call has the 45 s above). The local command that asks the daemon waits 90 s in all | `client/daemon/rename.go:16-18,32,52`, `client/daemon/commands.go:153-154`, `client/daemon/socket.go:178-180` |
| `sync` | no extra deadline (75 s total) | — |
| `HEAD /healthz` for the time (v0.5.21; §5.10) | 10 s; asked at once with a session's first sync (v0.5.22), and from 2 s after the start of every later sync it belongs to | `client/daemon/sync.go:47-51,119-146,276,326-327` |
| `release` | 5 min context, capped by the 75 s client timeout | `client/daemon/update.go:115-117,144` |
| release file download | the caller's context (5 min from the daemon), **not** the 75 s timeout; 30 min if the context has no deadline | `client/control/control.go:65-67,658-700` |

A coordinator MUST answer a sync within 70 s of receiving the request headers (55 s
long-poll plus build time). The relay's coordinator client uses the same 75 s / 70 s / 90 s
timeouts and a 30 s connect timeout (`relay/coordclient/coordclient.go:107-115`).

### 6.5 Early re-poll

The client cancels the outstanding sync request and immediately sends a new one (a "resync",
`client/daemon/sync.go:299-309,321-336,353`) when:

- the local managed-sshd port changes (`client/daemon/daemon.go:1149-1153`);
- the machine woke from sleep or its addresses changed (a *kick*): the daemon's sockets are
  first pinned again to the interface that now has the default route if an exit node is in
  use, then the control client is replaced, so the new sync goes over a new connection and
  carries a full report (`client/daemon/netwatch.go:152-167`);
- the exit routes are put in or taken away (04 §12.7): internet traffic starts to go into the
  tunnel for a chosen exit node (also one that is chosen and held but not available yet), or
  goes out directly again. The same kick, because connections made before now take the other
  path (`client/daemon/exit.go:269-273,294-297`). An exit node that comes into use or drops
  out while the routes stay in is no kick;
- a certificate renewal starts: the sync under way is ended and the next one waits for the
  renewal to finish (`client/daemon/sync.go:512-529`).

A resync request that comes while the loop waits after a failure does **not** end the wait
(§6.1); the sync after the wait reports what changed.

The coordinator sees a closed connection (or a newer sync from the same node, §5.4) and must
simply drop the waiting request.

---

## 7. `POST /api/v1/node/renew`

Issues a fresh node identity certificate for the **same identity key** (the public key of
the presented leaf), with the node's *current* owner, tranche and FQDN.

Request: any body; the coordinator does not read it. The upstream client sends `{}`
(`api.RenewRequest`, `core/api/api.go:701`).

Processing (`master/coord/renew.go:332-468`; see §2.3):

1. `renewAuth`: §2.3 with **renew-only certificates accepted** (strict **not** required: this
   is how a transferred, demoted or renamed node moves into its new identity, and how a node
   with an expired or superseded certificate gets back in), then the per-node renewal rate
   limit (§3.1: burst 3, one per hour) → **429** `too many requests; try again in <n>s`.
2. **A renewal asked again gets the same answer.** The coordinator keeps, per node,
   the last renewal it answered: the serial it was asked with (`from`), the serial and chain it
   issued (table `renewal`, 13 §13.2.19). If the node is active, the presented
   serial equals `from`, the issued certificate is still the node's `node_cert_serial`, is
   unexpired and not retired, and still names the node as recorded (owner, tranche, single DNS
   SAN = current FQDN), the coordinator answers **200** with that same `CertResponse`, without
   a commit (`master/coord/renew.go:306-330,354-362`). A coordinator MUST NOT issue a second,
   different certificate for a renewal repeated with the same certificate while the first is
   still current: the node could save the one that is then neither current nor previous. The
   same check is repeated inside the transaction of step 4, so two renewals that cross each
   other get one certificate.
3. **Renewal only when due**: let `fqdn` be the node's current FQDN
   (`""` if the node or its tranche is missing) and `due = leaf.NotAfter − 3.5 days` (half of
   the 7-day `LeafLifetime`). If the caller is strict **and** the presented leaf has exactly one
   DNS SAN equal to `fqdn` **and** the presented certificate is the node's current one
   (`node_cert_serial`) and is not retired **and** `now < due` → **429** with header
   `Retry-After: <whole seconds until due, + 1>` and
   `{"error":"the node certificate is not due for renewal until <due, RFC 3339 UTC>"}`; no
   commit. A non-strict caller (transfer, demotion), a renamed node (SAN ≠ current FQDN), and a
   caller with a retired, expired or superseded certificate may renew at any time.
4. In one store transaction (audit action `node.renew`, or `node.renew.adopt` when the
   presented certificate is adopted after a restore; actor
   `{user: owner id, host: "node:<node id>"}`):
   1. load the node and its tranche; if missing → **403** `{"error":"node not found"}`;
   2. if the node is not active (§2.3) → **403** `{"error":"node is not active"}`;
   3. judge the certificate's standing again on the record as it is now (§2.3 step 3); refused
      → **403** `{"error":"node certificate revoked or superseded"}`;
   4. if step 2 applies now, answer with the kept chain and change nothing;
   5. drop expired entries from `node_certs`, `service_certs` and `revoked_certs` (and the
      previous certificate once it is 30 days past its end);
   6. if the presented certificate is being adopted (§2.3 step 3), add it to `node_certs`, so
      that it is revoked with the node's other certificates when the time comes;
   7. if the caller is **not strict**, or the presented leaf's SAN is not the node's current
      FQDN (a renamed node), retire what was issued for the old identity or name:
      **every** unexpired node certificate on record (current, previous and any other) and
      every unexpired service certificate move to
      `revoked_certs` (13 §13.2.8), so they appear in `revoked_serials` until they expire
      (`master/coord/renew.go:409-417`, `core/model/model.go:524-537`). After a rename, those
      certificates name an FQDN that another node may later take. (The admin command that
      transfers, demotes or renames already does this at the time of the change, and so does
      a rename by the node itself or by its owner, §12.2; this covers any other path.)
   8. if 12 (`maxNodeCerts`) unexpired node certificates are on record → **403**
      `{"error":"the node already holds 12 unexpired node certificates"}`;
   9. issue a node certificate: subject from `(node id, owner id, tranche id)` and the
      current FQDN `<node>.<tranche>.<mesh_domain>`; key = the presented leaf's public key;
      issued by the tranche's current intermediate; validity `now − 5 min` to
      `min(now + 7 days, intermediate NotAfter)` (`master/ca/ca.go:71-72,492-509`; profile in
      01). Any CA error → 403 with its message; a certificate that came out for another key →
      403 `the renewed certificate is not for the node's key`;
   10. record the presented certificate as the previous one: `prev_cert_serial`,
       `prev_cert_not_after`, and `prev_cert_until` = the presented leaf's `NotAfter` if the
       caller is strict, the SAN is the current FQDN, and the presented certificate is neither
       retired nor expired; otherwise the zero time (it is then good for asking again, and
       nothing else);
   11. store the new serial as `node_cert_serial`, its NotAfter as `node_cert_not_after`, add
       it to `node_certs`, replace the node's `renewal` row (and delete other nodes' rows whose
       certificate has expired), and commit. The commit changes the `node` table, so it raises
       the map version (§5.5) and wakes every waiting sync. No map is sent for a plain renewal,
       and since v0.5.19 none is built for it either (§5.4).

**The presented certificate stays usable.** It keeps authenticating every call until the new
certificate is first used and one minute longer, or until it expires (§2.3 step 5). So a
renewal whose answer is lost, or a request sent with the old certificate just as the new one
is issued, does not lock the node out.

A plain renewal (strict, same name) does **not** put the superseded certificate into
`revoked_certs`: it stays valid for peers, relays and the gate (midway) until it expires. This is
deliberate: it has the same key, identity and name as the new one, so revoking it would protect
nothing and would make relays drop the node's registrations on every renewal.

Response 200 `CertResponse` (`core/api/api.go:681-685`):

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `cert_chain` | [][]byte | array of base64 DER | `[leaf, intermediate]` |
| `not_after` | time | RFC 3339 | the leaf's NotAfter |

All errors in step 4 are 403 (not 404/500).

### 7.1 Client renewal timing (`client/daemon/maintain.go:14-172`, `client/daemon/sync.go:500-588`)

- A client MUST renew before its leaf expires, and SHOULD NOT ask while more than half of
  the leaf's lifetime remains unless its identity or name changed or it was told to (409).
  Upstream renews when less than **3 days** remain, or at half the leaf's lifetime if that is
  shorter than 6 days (a leaf capped by its intermediate); with the 7-day lifetime that is
  about 4 days after issue, after the coordinator's 3.5-day "due" point. It acts at that
  instant (a timer, re-evaluated after a wake from sleep).
- A failed scheduled renewal is retried after **1 minute, doubling to 1 hour**
  (`renewRetryMin`, `renewRetryMax`), or after the answer's `Retry-After` if that is longer
  (§3.1; `client/daemon/maintain.go:114-126`). The backoff is reset by a wake from sleep or a
  network change.
- The client also renews at once when its map's `self.fqdn` is non-empty and not among the
  leaf's DNS SANs (the node was renamed) (`client/daemon/maintain.go:162-167`). A node that
  renamed itself does not wait for a map: it renews as soon as the rename is answered (§12.3).
  If the renewed certificate still does not carry that name, the upstream client records `the renewed
  certificate doesn't name this node as the network map does` and applies the retry backoff
  instead of renewing in a loop.
- A client MUST renew on a 409 from **any** node call and then repeat the call (§2.3). The
  upstream client does so for `sync` (§6.1) and for `service-cert`, `ssh-cert`,
  `ssh-host-cert`, `gate`, `release` and `rename` (`client/daemon/sync.go:590-618`); it repeats the call
  only if the renewal produced a new control client. A call answered 401 by a control client
  that has been replaced meanwhile is repeated once with the new one.
- **One renewal at a time.** The scheduled renewal and the 409-triggered one are serialized; a
  caller that waited for another's renewal does not renew again. While a renewal is under way
  the outstanding sync is cancelled and the next one waits (§6.5). A client MUST NOT run two
  renewals at once: each would get a certificate, and saving the one that is then neither
  current nor previous locks the node out (§7 step 2 makes this unlikely, not impossible).
- The renewal call has a 45 s deadline. On success the upstream client checks that
  `cert_chain` is non-empty, that `cert_chain[0]` parses, that its public key equals the node's
  identity key (else `renewal returned a certificate for another key`, nothing stored) and that
  it has not already expired (else `renewal returned a certificate that expired on <time>`). It
  then MUST: replace its stored chain with `cert_chain`, set its stored FQDN to the leaf's first
  DNS SAN (it changes on demotion or rename), **persist state before the first use of the new
  certificate** (its first use is what retires the old one on the coordinator, §2.3 step 5; a
  process that ended between the two would otherwise restart with a certificate that no longer
  works), and use the new chain for all subsequent connections (upstream builds a new pinned
  HTTP client, whose connections land in the node pool, §2.1). If the state cannot be saved,
  upstream uses the new certificate anyway, logs the failure and retries the save every minute.
  It then makes every relay register again over a new connection before the old one closes
  (07 §11.2), so relays dropping registrations made with a just-retired certificate don't
  interrupt relayed traffic.
- The relay daemon's renewal (hourly check, same 3-day threshold, also on a 409 from relay sync)
  is in 08 §4.6 and §9. The relay opens new connections to the coordinator after renewing
  (`relay/coordclient/coordclient.go:46-58`).
- All upstream clients and relays use the same 3-day threshold, so the "not due" 429 does not
  affect them in normal operation. A client that renews earlier (e.g. on every start) gets 429
  until 3.5 days before expiry and must keep using its current certificate.

### 7.2 Status summary

| Status | When |
|---|---|
| 200 | renewed, or the earlier answer again (§7 step 2) |
| 401 | §2.3: no certificate, or one that is not on record for the node (deleted node; a certificate unknown to the record and not adoptable; one expired more than 30 days ago fails the handshake instead) |
| 403 | node missing, not active, certificate no longer acceptable by the time of the commit, 12 node certificates on record, or issuance failed. The bounds of §8.1 are not asked: they never refuse a renewal |
| 421 | `-node-api-mesh-only` and not under the mesh SNI (§2.1) |
| 429 | rate limit (§3.1) or not due (§7 step 3); `Retry-After` set in both cases |

`renew` never answers 409.

### 7.3 Expiry and recovery (informative)

A node whose leaf expired at most 30 days ago can still renew with it
(it is renew-only: every other call gets 409, which makes the client renew), provided the
certificate is the node's current or previous one and the node still exists and is active; a
node that was switched off for a week comes back by itself. After 30 days the handshake fails
(§2.2) and the node must be re-enrolled (02). For 7 days after `master restore`, a node
holding a certificate issued after the backup was taken renews with it and is taken back
(adoption, §2.3 step 3; 13).

A node whose `key_expires_at` passed (90 days for exposed tranches, 180 days otherwise,
`master/coord/netmap.go:575-582`) is not active: it receives quarantined maps and 403 on renewal
until an admin re-authorizes it (`master node reauthorize`; 13). The upstream client warns from
30 days before that date (12).

---

## 8. `POST /api/v1/node/service-cert`

Issues a TLS server certificate for `<name>.<node fqdn>` to the calling node only.

Request `ServiceCertRequest` (`core/api/api.go:675-679`):

| JSON | Type | Encoding | Required | Meaning |
|---|---|---|---|---|
| `name` | string | — | yes | one DNS label: 1–63 chars of `a-z`, `0-9`, inner `-`; not reserved (`core/validate/validate.go:67-94`). The further rules for node names (§12.2: names reserved for nodes, top-level domains) do not apply to service names |
| `public_key` | bytes | base64 of PKIX (SubjectPublicKeyInfo) DER | yes | the service's public key (the upstream client generates ECDSA P-256) |

Processing (`master/coord/nodeapi.go:582-657`): 409 for a renew-only certificate (§2.3); 429
from the per-node rate limit (§3.1: burst 10, one per 5 min); 409 if not strict
(`node identity changed; renew first`); 400 `malformed request`; 400 with the label error for a bad `name`; 400 `bad public key` if the DER
does not parse; then, in one store transaction (audit action `node.service-cert`, actor
`{user: owner id, host: "node:<node id>"}`): 403 `node is not active`; 403
`relays get no service certificates`; expired entries are dropped from the node's
`node_certs`, `service_certs` and `revoked_certs`; 403 `the node already holds 64 unexpired service
certificates` if 64 (`maxServiceCerts`) remain; **429** if too many certificates are on record for the node or for
its owner's nodes, and, at the commit, if the owner's nodes have used up their journal budget (both new in
v0.5.22, §8.1); on an issuance or other store failure, 403 with the
generic `the coordinator could not complete this request; try again later`.
The certificate is issued by the node's tranche intermediate for DNS name
`<name>.<node>.<tranche>.<mesh_domain>`, EKU `serverAuth` only, validity `now − 5 min` to
`min(now + 7 days, intermediate NotAfter)` (`master/ca/ca.go:547-561`).

Issuance is recorded: `{serial, not_after}` is appended to the node's `service_certs`
(13 §13.2.8) and committed. Consequences: the commit raises the map version (every long-poll
wakes, §5.5, but no map is sent for it, and since v0.5.19 none is built, §5.4); while the node
is not active, or after a transfer, demotion or rename, the serial is listed in
`revoked_serials` (maps, gate configs, relay syncs) until it expires, and the gate (midway)
refuses an upstream presenting it (11).

Response 200: `CertResponse` (§7). The upstream client checks that the chain is non-empty, that
the leaf parses, has a DNS SAN and carries the key it generated (else `coordinator returned a
certificate for another name or key`) (`client/daemon/daemon.go:1813-1851`). No renewal is
performed by the daemon; callers re-run `subspace cert` (12).

### 8.1 Two bounds for an owner's nodes (new in v0.5.22)

**Certificates on record.** The coordinator holds the unexpired node and service certificates on record, the retired
ones counted, to **256** for one node and **2048** for all nodes of one owner together; what counts and why is in
[01 §7.2](01-pki.md). At either bound `service-cert`, and nothing else, is refused, after the checks above
and in the same transaction (`master/coord/certroom.go:16-98`, `master/coord/nodeapi.go:630-648`):

- **429**, `Retry-After: <seconds until the first of them expires, rounded up>` (at most 7 days), and
  `{"error":"this node has <n> unexpired certificates on record, revoked ones included, and gets no more until
  some expire; the first of them expires at <RFC 3339 UTC>"}`, or the same for `the nodes of this node's owner
  together have <n> …, and get no more until some expire; …`.

One node meets it only if it asks for its services' certificates again and again, or was renamed with many of
them. The count is taken from the store: restarting the coordinator, or the node, changes nothing.

**Journal budget.** Every commit adds to the coordinator's journal. What `service-cert` and `rename` add is
counted for all nodes of one owner together, with the store's defaults about **8.5 MiB** in a day, which fills
again evenly over 24 hours ([02 §7.9](02-enrollment-and-web.md); `master/db/budget.go:11-61`). A commit past
it is not made, and the two calls answer (`master/coord/nodeapi.go:586-592,649-651`,
`master/coord/rename.go:192-194`):

- **429**, `Retry-After: 900`, `{"error":"the nodes of this node's owner have made too many changes today; try again
  later"}`.

Another node's calls can use it up. It is room for about a thousand service certificates in a day. No other
call of a node counts in it, and none is refused for it.

**Client.** A node MUST go on with what it has when it gets either: its enrollment, its certificates and its
map are not touched. It MUST NOT repeat the call before `Retry-After` is over, and SHOULD show the text to
whoever asked, since it says what has to happen first; it MUST NOT renew or enroll again to get past it. The
upstream client makes both calls only when someone runs `subspace cert` or `subspace rename`, and fails with
`coordinator: <text> (HTTP 429)`. A program that asks for certificates by itself SHOULD keep each until it is
due, and not ask again for one it still has.

---

## 9. Compatibility

**No compatibility with v0.5.14 and earlier.** A coordinator of this network (v0.6.0-next, v0.5.15
and every release since) and clients, relays or gates of v0.5.14 or earlier ("old" below; the
v0.6.0-next contract calls them v0.5.x) cannot work together in either direction; the network
was replaced, not upgraded, and every node enrolls anew. The version tags from v0.5.15 on
are on the new network. Concretely:

- **TLS name.** Enrolled clients send SNI `master.<mesh_domain>` and expect a mesh certificate
  for that name; old clients send `hyperspace.<mesh_domain>` (answered with the public
  certificate, which does not chain to their pinned root) and old coordinators have no
  `master.<mesh_domain>` certificate: every handshake fails.
- **Pinned coordinator key.** `coordinator_key` is a 2727-byte tagged sx1 public key (was a
  32-byte Ed25519 key), and maps are signed with sx1 under context `"subspace netmap"` (was
  Ed25519 over `"subspace-netmap-v1\x00" ‖ payload`): neither side verifies the other's maps.
  The enrollment fingerprint is computed over the new key (02).
- **Static KEM key.** `mlkem_static_pubkey` is a 1701-byte sx1 keyx key (was a 1184-byte
  ML-KEM-768 key); the coordinator refuses an enrollment with any other size or an invalid key
  (`bad static KEM public key`, 02), and the key exchange uses new message types (06).
- **Client state.** A client state file from v0.5.14 or earlier (no `kem_key`) is reset on load: fresh
  keys, `server` cleared, the node must enroll again (12).

**What is still negotiated.** Within v0.6.0 the following gates are live code and a
client MUST handle both outcomes (00 §9.4 has the capabilities of v0.5.19 in one table):

- The coordinator never requires any `SyncRequest` field: absent ports are 0, absent lists
  empty, absent `ssh_host_legacy` false, absent `caps` none. A peer that has not synced since
  the coordinator process started has no live state; it still appears in maps but without
  `endpoints`, with `pq_port` 0 and no `client_version` (04 §7.4).
- Sync capabilities `kem-hash`, `report-hash` and `map-delta` (§5.1.1) and `need_kem` (§5.1.3): a
  client that lists none of them gets every key in full and every map whole, and always sends its
  full report; a coordinator that doesn't list `report-hash` in `Subspace-Sync-Caps` gets full
  reports.
- `pq-resp-tag`, `pq-sealed-frames` and `pq-wg-port` in `caps` (§5.1.1): a coordinator that does not
  know a name ignores it, and the node's entry in its peers' maps then never lists the peer
  capability; a client that does not list it never gets it there. Either way the pair uses the
  older key-exchange form, the frames in the clear, or the exchange's own ports (06).
- Compression goes by `Accept-Encoding` alone, request by request, and no version or capability
  stands for it (§3, §5.9).
- Peer wire forms `punch2` and `pq-large-fragments` (`Peer.caps`, 04 §5.5) and the reply-only
  trimming (04 §5.2) are decided by
  `-withhold-from-old-clients` and, without it, by whether both nodes send a session token and
  the peer reports a version `release.Since` places at or after `v0.5.8` (`versionSince`,
  `master/coord/netmap.go:418-422`). A binary of the signed v0.6.0 release reports `v0.6.0`
  and passes that test. A build made at a commit without a tag reports `vX.Y.Z-N-g<commit>`
  (e.g. `v0.5.16-3-g1a2b3c4`; §5.1), which passes it from a v0.5.17 coordinator on and never
  passed it before (a v0.5.16 coordinator took releases only); upstream's
  own deployment script installs the coordinator with
  `master serve -withhold-from-old-clients`
  (`deploy/next/install-master.sh:200`), so every peer in every map is bare when reply-only and
  carries both caps. A client MUST NOT rely on its reported version for these forms.
- **Punch calls go by the reported version alone** (07 §3.15, §10.2; 04 §5): a node sends a
  punch call to a peer only when `release.Since` places `peers[].client_version` at or after
  `v0.5.16` (`peerSince`, `client/daemon/apply.go:95-103,418`; a v0.5.16 sender: only a plain
  release `vX.Y.Z` ≥ `v0.5.16`). No `caps` name
  and no coordinator flag stands for it. A third-party client that handles punch calls
  therefore gets them only if it reports such a `client_version`, and a client that reports
  one is sent them and MUST act on them as 07 §10.2 specifies; one that could and doesn't MUST report a
  string that is placed nowhere, and one whose WireGuard owns its port reports its release and drops
  them (00 §9.2). From v0.5.17 a build that reports
  `vX.Y.Z-N-g<commit>` after such a release is called as well; one that reports `dev` or
  nothing is never called, whatever it implements; neither is
  a peer the coordinator has no report from, or whose entry is bare (both come without
  `client_version`). Since v0.5.22 a string that is placed nowhere is not passed on at all (§5.3): peers see such
  a node as one whose version is unknown, which decides the same as the string did.
- A coordinator stores `client_version`, `datapath` and `instance` only when well-formed
  (§5.3); odd values from third-party clients become `""` (peers then treat the version as
  unknown, 06). It also drops a `pq_port` that is neither `wg_port + 1` nor ≥ 1024 (and ≠
  `wg_port`), and an `ssh_port` other than 22, 822 or ≥ 1024: a third-party client SHOULD put
  its key-exchange port at `wg_port + 1` and run any managed sshd on 22 or an unprivileged port
  (822 only as a fallback), or peers won't be told of them.
- Map fields a client may not know: unknown fields are ignored (§1). The map fields that
  v0.6.0-next added (`self.exit`, `peers[].exit`, `exit_clients`) are in 04 §8; relay-sync and
  gate-config fields in 08 and 11.
- **Clients and the connection pools.** Every upstream client presents its node certificate
  on every pinned connection and so lands in the node pool while its certificate is current. A
  client that sends node API calls without a certificate on some connections (none should:
  they would fail `nodeAuth`), keeps more than 8 connections, presents a renew-only
  certificate, or makes anonymous calls on long-lived connections, sees those connections
  closed after 15 s idle or at the latest after 5 min, and MUST reconnect. The same goes for
  a connection made with a certificate that has stopped being current since (within 30 s,
  §2.1), and for the connections of an owner whose nodes together hold more than 256.

### 9.1 Mixed deployments: v0.6.0-next, round-9 builds and the releases since v0.5.15

Nothing in this chapter needs both ends to change at once. "Old" below is a component from before
the change in the first column (down to the v0.6.0-next contract, upstream `2b5e305`); "new" is one
at this contract. The coordinator,
relay and gate binaries are not part of the signed release, which holds the `subspace` client
for darwin/arm64, linux/amd64 and linux/arm64 (10), so a coordinator may run a build from
before or after the clients' release.

| Change | New client, old coordinator | Old client, new coordinator |
|---|---|---|
| `POST /api/v1/node/rename` (§12; v0.5.15) | the path is unknown: **404**, plain-text `404 page not found` (§3). The upstream client reports `the coordinator can't rename nodes yet (it is older than this client); ask an admin (master node rename)` and changes nothing (it treats 405 the same) | never calls it. When an admin or the owner (account page) renames it, its certificates are retired: every call gets 409, which it answers by renewing, as v0.6.0-next already requires (§2.3) |
| `pq-resp-tag` in `caps` (§5.1.1; round-9) | ignored as an unknown name; no peer of the node is told, and its pairs use the older form | not listed, so the node's entry never carries the peer capability |
| `requester` in `SSHCertRequest` (§4, 09; round-9) | ignored as an unknown field; one bound of 16 pending approvals per node | absent: its requests share the bound of 16 for requests without a requester. An `approval` id is honoured only with the public key it was asked with, which an old client presents anyway when it polls with the same key (09) |
| `enroll/poll` rate limit and body bounds (§3.1, 02; round-9) | no limit | a device that polls every `interval` seconds stays far below the limit; a client that treats a 429 on a poll as final (an old relay does, 08) can lose an enrollment to it, but only where far more polls come from its address than enrolling devices make |
| connection pools (§2.1; round-9) | — | a client that keeps using a connection made with a superseded certificate finds it closed sooner; one that follows §7.1 notices nothing |
| body over its bound refused (§3; round-9) | — | 400 as before |
| `client_version` and punch calls (§5.1, 07; v0.5.16) | the coordinator passes `client_version` on as before; the call is between the two clients and the relay | a client older than v0.5.16 reports an older version or none and is never sent a punch call; it also sends none |
| `key_changes` in the sync request (§5.1; v0.5.18) | ignored as an unknown field: nothing is logged. The client still leaves the peer out and shows it in its own status (04 §10.2). While the list is not empty its report is never matched by hash (§5.1.2) | absent: the client has no pins, takes every map whole, and the coordinator logs nothing |
| `call_mapped_only` in a peer entry (04 §8.3; v0.5.18) | never sent: the client lists its interface addresses in punch calls to gate hosts as before | ignored as an unknown field: the same |
| public endpoints a node reports (04 §6.3; v0.5.18) | passed on to peers on the node's word, as before | a client's public endpoint that its syncs do not come from reaches its peers only once one of them reports having met it there |
| per-owner limit on SSH certificates (§3.1; v0.5.18) | no such limit | a 429 like the per-node one; clients already wait `Retry-After` |
| `map_hash` and `map-delta` (§5.1, §5.6; v0.5.19) | both ignored as unknown; every map comes whole, as JSON, and the report's digest is the same on both sides (§5.1.2) | neither is sent: every map comes whole |
| gzipped answers (§3, §5.9; v0.5.19) | only release files were ever compressed | by `Accept-Encoding` alone, whatever the client's version: every upstream client and relay asks for gzip and undoes it. A third-party client that sends the header and doesn't undo gzip can't read its maps any more: it MUST decode, or stop sending the header |
| KEM keys by hash without a record of the map held (§5.1.3; v0.5.19) | after a restart of the coordinator every key comes in full | a client that lists `kem-hash` gets most keys by hash there too. It resolves them from the keys it keeps, and asks with `need_kem` for what it lacks, as it had to for every map |
| `need_kem` answered at once (§5.4; v0.5.19) | the answer can take up to a minute when the same map had just been sent twice | served at once |
| `pq-sealed-frames`, `pq-wg-port` in `caps` (§5.1.1; v0.5.19) | ignored as unknown names; no peer of the node is told, and its pairs use the older forms | not listed, so the node's entry never carries them. The old client sees the names in its peers' `caps` and ignores them |
| names held by DNS records (§12.2; v0.5.19) | takes such a name; the node keeps it when the coordinator is updated | 403 like any taken name |
| reasons of a refused SSH certificate (§4; v0.5.19) | a reason also for a node that the caller can't reach but that may reach it | other text in the same 403 |
| the mesh's time (§5.10; v0.5.21) | nothing to negotiate: an older coordinator sends `Date` and answers `HEAD /healthz` as well | goes by its system's clock. That differs from what its new peers go by only as far as the clock is wrong (§5.10) |
| at most four certificates, P-256 intermediates (§2.2; v0.5.21) | no difference | no difference: every upstream client and relay sends the two it was given |
| 16 KiB of headers, 4 or 32 requests at once, frames of 16 KiB, the pace (§2.1; v0.5.22) | the older, wider limits | no difference for a client or relay from v0.5.16 on (below) |
| certificates on record, journal budget of an owner's nodes (§8.1; v0.5.22) | no such bounds | a 429 like any other: the command fails with the text |
| limits on renames (§12.2; v0.5.22) | two of one node, then one every 2 hours; none for an owner's nodes together, and no check for room | a 429 like the older one, with a text that says which limit it was |
| limit on host certificates for an owner's nodes (§3.1; v0.5.22) | only the limit per node | a 429 like the per-node one |
| changes only for a request that lists `map-delta` (§5.4; v0.5.22) | no difference: a client sends both or neither | no difference: every upstream client that sends `map_hash` lists the name in the same request |
| `client_version` in peers' maps only in a build's form (§5.3; v0.5.22) | gets the string as it was reported, `dev` included | gets none for such a peer, which it treats as one that has not synced |
| 503 on a long poll when the coordinator stops (§5.4; v0.6.0) | the poll is cut off with its connection after up to 10 s, which it handles as any network error | a failed sync like any other: every client from v0.5.16 on retries, and reads `Retry-After` |
| 429 for a second long report, release files per owner, whole maps in turn (§3.1, §5.3; v0.6.0) | no such bounds | a 429 like any other; a map that comes later |
| no redirects followed, poll interval held to 1–60 s (§3, 02 §4.1; v0.5.22) | no difference: no coordinator redirects these calls, and all send `interval` 3 | none |

A new coordinator with old relays and gates, and the reverse, is unaffected by anything in this
chapter but the compression: the answers of `relay/sync` and `gate` come gzipped to them too, and
they undo it.

**Clients and relays from v0.5.16 to v0.6.0 and the limits of §2.1.** The upstream code of all eight releases was
compared for this; none of them needs a change:

- *Headers.* The program itself sets `Content-Type`, and from v0.5.19 on `Subspace-Delta-From` (64 hex digits)
  on a release download. Go's HTTP library adds the host, path and method, `User-Agent`, `Accept-Encoding` and
  `Content-Length`. That is well under 1 KiB of the 16 KiB, and some ten of the 224 fields (at v0.6.0:
  `client/control/control.go:251-260,589-597,676-682`, `relay/coordclient/coordclient.go:155-165`).
- *HTTP/2.* All of them use the library's own transport and set none of its limits on streams, frames or
  windows (`client/control/control.go:138-151`, `relay/coordclient/coordclient.go:98-119`). It goes by what
  the coordinator announces: a request past the limit on streams waits or opens another connection, frames
  hold 16 KiB, and a body waits for the window.
- *Four requests at once* are enough where a connection has no current certificate. A client or relay that
  enrolls makes one request at a time, with a body of 2 to 3 KiB and then of under 100 bytes; one with a
  renew-only certificate has its sync refused and renews. With a current certificate the limit is 32, as
  before, for one long-poll (two on a gate host) and a few short calls.
- *The paces* are far above an enrollment's poll every 3 s and the few KiB it sends.

---

## 10. Open questions

1. (Resolved.) `revoked_serials` also lists a **deleted** node's unexpired certificates (node
   and service), kept in `retiredcerts` until they expire (01 §7, 13 §13.2.15).
2. Which public-key algorithms `service-cert` accepts beyond what `x509.ParsePKIXPublicKey`
   parses and the CA can sign is not pinned down here (see 01).
3. The renewal "due" rule (§7 step 3) uses `ca.LeafLifetime / 2` relative to the presented
   leaf's NotAfter. A leaf that was capped by its intermediate's expiry (shorter than 7 days) is
   therefore "due" earlier than half its actual lifetime; the upstream client's own rule (§7.1)
   uses half the leaf's actual lifetime, so for such a leaf it asks after the coordinator's
   "due" point and is not refused.
4. The connection pools' tie-breaks (§2.1) are tuned against denial of service and changed in
   every security round; a client cannot observe them except as connections closed early, and
   SHOULD NOT depend on any of the numbers beyond the per-node limits stated as client
   requirements.
5. The list of top-level domains a new node name is checked against (§12.2) is the one upstream
   embeds at build time (IANA's of 2026-12-10 plus fourteen private-use labels). A replacement
   coordinator built with a later list refuses a few names more; nothing else depends on the
   two agreeing, because the check is the coordinator's and applies to new names only. The
   upstream client checks a rename against its own embedded copy first (§12.3), so a client
   and a coordinator of different builds can differ on a label added in between.

## 11. Docs vs code

- `docs/spec.md` at `3724ec6` describes the node API under the names this chapter
  uses (`master`, `master.<mesh_domain>`, sx1-signed maps); `docs/deploy-next.md` describes the
  deployment. This chapter follows the code at `3724ec6` (tag `v0.6.0`).
- (v0.6.0) `docs/spec.md` has the bound on an owner's release files, the answer to long polls at a stop, the room for
  requests on a connection, the pace of reading, the turns for whole maps and the long reports; `docs/operations.md` says that more than some 200
  cookies get a 431. They agree with the code (§2.1, §3.1, §5.3, §5.4). What they don't say: the 50 ms of §2.1.
- (v0.5.22) `docs/spec.md` has in §3 the limits on an owner's host certificates and the journal budget for
  what nodes ask for, in §3a the limits on renames ("twice at once, then once a day", 120 for all of an
  owner's nodes, and a rename refused with 429 while its certificates could not all be issued again), in §5
  that clients and relays follow no redirect, and in §10 how many certificates are on record, that a map goes
  out as changes only if the same request lists the capability, and, under "Listeners", the 16 KiB of headers
  with the 431, 4 or 32 requests at once and the pace. `docs/operations.md` tells an operator what the
  messages mean: the 431, the 429s of §8.1 and §12.2, and a relay configuration over 4 MiB. All of it agrees
  with the code (§2.1, §3, §3.1, §5.4, §8.1, §12.2). What they don't say: the frame size and the windows, the
  texts of the answers, the `Retry-After` of an hour where a rename waits for room (§12.2), and that
  `client_version` reaches peers only in a build's form.
- (v0.5.21) `docs/spec.md` §10 has a new entry, "The mesh's time (`client/meshtime`)", and says
  under "Node certificates and re-admission" that a peer's certificate may come with at most three
  others, of which those with an ECDSA P-256 key are looked at; both as the code does (§5.10, §2.2).
  `docs/operations.md` says what an operator sees when a clock is wrong.
- (v0.5.19) `docs/spec.md` §10 has new entries on "Maps as changes", "Which keys go by hash",
  "Compression" and "What the master keeps from one commit to the next", and new names under
  "Capabilities" and "Peer capabilities". They agree with the code. What they don't say: changes are
  sent only when they come to less than three quarters of the new payload, the signature not counted
  (§5.4; `master/coord/mapdelta.go:171-193`); a node also "says it holds a map" by a `map_hash` with
  `known_version` 0 (§5.1.3); `need_kem` is answered "at once" only after a map that named keys by hash
  (§5.4). Under "Report churn" it says that a commit builds no map if it changed "only rows of nodes
  (up to 32) that are neither the node itself nor were or are among its peers"; the code builds every
  map when one of those nodes is a relay or has an operator's DNS record at or under its name, and
  when the list of revoked certificates changed with it (`master/coord/mesh.go:268-279`).
- (v0.5.19) `docs/spec.md` §0 ("Mesh naming") describes the names held by DNS records, §3a the account page's limit of 20
  names, and §8 the release deltas, as implemented (§12.2, §3.1, §4).
- (v0.5.18) `docs/spec.md` §3d ("What the trust model means") describes `key_changes` as §5.1 and
  §5.3 do ("the node reports the ids with its next sync …, which the master logs"). The spec does not say that the
  coordinator takes at most 16 ids of the form of a node id from a report, nor that a report with
  `key_changes` hashes differently for a coordinator that does not know the field (§5.1.2).
- docs/spec.md §6 says revocation is "a master-pushed denylist plus expiry", and §10 ("Node
  certificates and re-admission") that demotion, transfer, rename and deletion revoke a node's
  certificates. The code does this through `revoked_serials` (every unexpired node and service
  certificate of every inactive node, plus certificates retired by transfer, demotion or
  rename): the gate refuses such upstream certificates, relays refuse such registrations, and
  nodes refuse relays presenting them. Deleted nodes are covered too. The coordinator's own
  check of a caller's certificate is the standing of §2.3, not this list.
- docs/spec.md §3 ("Lifecycle") says a node that misses updates fails closed when its lease
  runs out, and §0 that the master sends a node its map again when the lease is half over;
  both as implemented (§5.5, §6.3).
- docs/spec.md §5 describes the mesh TLS name `master.<mesh_domain>` and
  `-node-api-mesh-only` as implemented (§2.1). It says the mesh certificate is "renewed
  automatically"; the code re-issues it when a third of its 30-day lifetime is left, and on
  every restart (`master/coord/meshtls.go:33-54`).
- docs/spec.md §10 ("Node certificates and re-admission", "Network maps and sync") matches the
  code for node certificates, the 409 and 401 answers, sync capabilities, pacing and report
  churn as specified here. Details it does not state: the report digest is computed over Go's
  re-encoding of the parsed request (§5.1.2); besides the limits it names, each node's changes
  to its own report are paced on their own (20, then one per 30 s, §3.1;
  `master/coord/limits.go:78-81`). It says "For 5 s after a start, nodes that hold a map are
  not sent one"; in the code the hold applies to requests with a non-zero `known_version`,
  whatever the node actually holds (§5.4; `master/coord/nodeapi.go:294-301`).
- docs/spec.md §10 ("Listeners") describes the three connection pools, the node reserve, the
  per-owner share, the 30 s recheck and the accept rate as implemented (§2.1). Its "a quarter of the total (at
  least 200)" for one owner's nodes is `max(total/4, min(total, 200))`
  (`master/cmd/master/listen.go:245-247`).
- docs/spec.md §3a ("Flows", "Renaming a node") describes `POST /api/v1/node/rename` as
  implemented (§12).
- (v0.5.20) docs/spec.md was corrected where this section had listed a difference: a reported SSH port may be
  822 too (§10; §5.3 here); the 2 s for an unread HTTP/1.1 body apply "in every pool", and a full anonymous pool
  looks at the allocation first, then the network (§10; §2.1); a taken name is 403 for the node's call (§3a; §12); and
  what a node reports at enrollment and what with each sync (§5; §5.1).
- docs/spec.md §10 ("Network maps and sync", "Capabilities") names `kem-hash`, `report-hash` and
  `map-delta` as what `Subspace-Sync-Caps` answers; `pq-resp-tag`, `pq-sealed-frames` and `pq-wg-port`
  are described under "Peer capabilities" as given on the peer's own word in `SyncRequest.caps`, as
  implemented (§5.1.1).
- docs/spec.md §10 ("Leases") says a lease is over "when the wall clock reaches its end, or
  when the time it had left on arrival has passed on the monotonic clock, whichever is first",
  as implemented (§6.3); the code measures the time passed as the monotonic difference or, where
  that is larger, the wall clock's, the latter only as far as a boot clock bears it out
  (`core/wireguard/noise.go:54-76`), which also counts time asleep.
- docs/spec.md §10 ("Sync never ends") describes the 401 and 409 handling, the jittered waits,
  `Retry-After` and the 1 s spacing of syncs as implemented (§6.1).

---

## 12. `POST /api/v1/node/rename` (v0.5.15)

Renames the calling node. The node renamed is the one the client certificate names, never one
named in the request (`master/coord/rename.go:156-209`). It is how a node's owner renames it
from the node itself: `subspace rename <new-name>`, run as root on the node, asks the daemon,
which makes this call (12 §12.1.17). The same rename is made by an admin on the coordinator
host (`master node rename`, 13 §13.6.4) and by the owner on the account page with a key touch
bound to the node and the new name (02); all three go through one function
(`coord.RenameNode`, `master/coord/rename.go:65-81`), with the same name checks and the same
effect on the node's certificates. An owner cannot rename a relay or a gate host, or a node
that is not active; an admin can.

A coordinator from before v0.5.15 does not have the path and answers 404 (§3, §9.1).

### 12.1 Request and response

Request `RenameRequest` (`core/api/api.go:660-664`):

| JSON | Type | Required | Meaning |
|---|---|---|---|
| `name` | string | yes | the node's new name: one DNS label a node may take (§12.2 step 5) |

Response 200 `RenameResponse` (`core/api/api.go:666-673`); all three fields are always present:

| JSON | Type | Meaning |
|---|---|---|
| `old_name` | string | the node's name before the call |
| `name` | string | the node's name now: the request's `name` |
| `fqdn` | string | the node's FQDN now: `<name>.<tranche>.<mesh_domain>` (`master/coord/netmap.go:35-37`) |

`old_name` equal to `name` means the node already had the name and nothing was changed.

Example:

```json
{"name": "desk-2"}
```

```json
{"old_name": "desk-1", "name": "desk-2", "fqdn": "desk-2.home.mesh.example.net"}
```

### 12.2 Coordinator processing

In this order (`master/coord/nodeapi.go:48`, `master/coord/rename.go:83-209`,
`master/db/db.go:1084-1280`, `core/validate/validate.go:16-94`, `core/validate/tld.go:11-42`):

1. `nodeAuth` (§2.3): **401** without a certificate or with one not on record; **409**
   `this node certificate is expired or superseded; renew the node certificate` for a renew-only
   certificate.
2. The limit on the node's **calls** (§3.1): burst **2**, one token per **2 hours**, per node id →
   **429** with `Retry-After` and `too many requests; try again in <n>s` (`limitRename`,
   `master/coord/limits.go:112-114`). Every call that gets this far takes one: a refused
   rename and one that changes nothing included, since a refusal says that a name is taken. The bucket
   is in memory (§3.1). (Changed in v0.5.22: renames on the owner's account page no longer take from this one; the
   limits on renames that go through are in step 5.9.)
3. If not strict → **409** `{"error":"node identity changed; renew the node certificate"}`
   (body not read).
4. Parse the body (§3) → **400** `{"error":"malformed request"}`.
5. The checks 1 to 8 are made on the store as it is; then 9; then 1 to 8 are made again, with 10, in one store
   transaction (audit action `node.rename`, actor
   `{user: owner id, host: "node:<node id>"}`, the owner id being the certificate's `owner=`):
   1. the node or its tranche is missing, or the node's owner on record is not the
      certificate's `owner=` → **403** `no such node` (a strict caller's node is its owner's,
      so this is only a node deleted since `nodeAuth`);
   2. the node's tranche is the relay tranche or a gate tranche → **403**
      `relays and midway hosts are renamed by an admin (master node rename)`;
   3. the node is not active (§2.3) → **403**
      `this node is not active (suspended, or its keys have expired); ask an admin`;
   4. `name` equals the node's current name → nothing is changed and nothing committed: no
      audit row, the node's certificates stay as they are. The answer is 200 with
      `old_name` = `name`;
   5. another node **of the same owner** has the name → **403**
      `you already have a node named "<name>"`;
   6. `name` is not a name a node may take → **400** with the reason. The rule
      (`validate.NodeName`; 00 §5.2 and §5.7) and its texts, checked in this order:
      - 1–63 bytes → else `name "<name>": must be 1-63 characters`;
      - only `a-z`, `0-9` and `-`, the `-` neither first nor last → else
        `name "<name>": only lowercase letters, digits and inner hyphens are allowed`;
      - not a reserved label (`www`, `api`, `relay`, `master`, `subspace`, `midway`,
        `localhost`; the list also holds `_acme-challenge` and `_midway`, which the character
        rule has already refused) → else `name "<name>" is reserved`;
      - not one of the names reserved for nodes (`wpad`, `isatap`, `autodiscover`,
        `autoconfig`, `local`, `localdomain`, `broadcasthost`, `ip6-localhost`,
        `ip6-loopback`, `ip6-localnet`, `ip6-allnodes`, `ip6-allrouters`) → else
        `name "<name>" is reserved for nodes`;
      - not a top-level domain: a label of the DNS root zone as IANA lists it (upstream embeds
        the list of 2026-12-10, version 2026121000, `core/validate/tlds.txt`), or one of
        `internal`, `lan`, `home`, `corp`, `intranet`, `private`, `local`, `localdomain`,
        `localhost`, `test`, `example`, `invalid`, `onion`, `alt` → else
        `name "<name>" is a top-level domain, and names under it would lead to this node: pick another, such as <name>-1`.

      The rules apply to **new** names only: a node that holds such a name from before keeps it.
   7. the name is taken → **403** `the name "<name>" is taken; pick another`. It is when
      (`db.CheckNodeName`, `master/db/db.go:1257-1280`)
      - it is a tranche's name;
      - a DNS record `<name>.<tranche>.<mesh_domain>` exists (04 §5.1);
      - **(v0.5.19)** the node would answer for the short name of an operator's DNS record (below);
      - another node has it (any owner, any tranche: node names are unique in the deployment);
      - **(v0.5.18)** a node of **another owner** had it and gave it up in a rename, or was deleted
        under it or after giving it up, less than 24 hours ago (`db.NameHeld`,
        `master/db/db.go:1215-1255`; 00 §5.2).

      The five cases get one answer, so that a member cannot learn other users' node names, the
      tranche names and the record names from the refusals;
   8. **(new in v0.5.22)** there is no room to issue the certificates again that the rename revokes
      (`roomToRename`, `master/coord/certroom.go:100-130`; [01 §7.2](01-pki.md)) → **429**, `Retry-After: 3600`,
      with one of
      - `this node was renamed too often lately; try again later`: more than 10 unexpired node certificates are on
        record for the node, and the renewal into the new name and the one after it have to fit into 12 (§7 step 4);
      - `a rename revokes this node's <n> service certificates, and it was renamed too often lately to be issued as
        many again; try again later`: with *n* more, over 256 certificates would be on record for the node;
      - `a rename revokes this node's <n> service certificates, and its owner's nodes together have too many
        certificates on record to be issued as many again; try again later`: over 2048 for the owner's nodes;
   9. **(changed in v0.5.22)** the limits on renames that go through (`allowRename`,
      `master/coord/rename.go:115-139`, `master/coord/limits.go:115-125`), each a bucket in memory that starts
      full → **429** with the `Retry-After` of the empty one:
      - of this node, together with those its owner makes on the account page (02 §7.8): **2**, then one per
        **24 hours**; `this node was renamed too often lately; try again later`;
      - of all nodes of the owner together: **120**, then one per **2 hours**; `the nodes of this owner were
        renamed too often lately; try again later`.

      What one of the checks 1 to 8 refuses takes no token, and neither does a rename to the name the node has. An
      admin's `master node rename` takes none and is held to neither 8 nor 9;
   10. otherwise the node is renamed (below) and the transaction commits.

   If the commit would take the owner's nodes over their journal budget, the answer is **429** with
   `Retry-After: 900` (new in v0.5.22, §8.1), and nothing is renamed; the tokens of step 9 are spent.
   A failure of the store is answered **500** with the generic
   `the coordinator could not complete this request; try again later` (§5.4).
6. **200** `RenameResponse`.

In every error text `"<name>"` is the requested name as Go's `%q` prints it (in double quotes,
with Go escapes for `"`, `\` and non-printable bytes). Clients MUST branch on the status (§3).
The refusals of step 5 are 400, **403** or 429 **and never 409**: a 409 on any node call means "renew, then
repeat" (§2.3), and a client that follows that rule would renew and ask again for nothing.

**Names held by DNS records (new in v0.5.19;** `master/db/db.go:1128-1213`**).** A short name is looked
up in the tranche zones a node sees, and then in the mesh domain (04 §5 step 7), and in its zone a
node answers for its own name and for every name under it. A node called `git` would therefore answer
for `git`, on every node that may reach it, before the operator's record `git.<mesh_domain>` does.
What a record is called is the operator's to decide, so the record has its short name first:

- The **short name** of a record under the mesh domain is its name without `.<mesh_domain>`, and, if
  the last label of what is left is a tranche's name, without that label too.
- A new name for a node in tranche T is refused if it equals the short name of any record, or if a
  record's short name ends in `.<name>`.
- Not counted are records in T's own zone (`….T.<mesh_domain>`; only the node's exact name is refused
  there, the second case above), records outside the mesh domain, and a record whose only target is
  this very node (one node, no addresses): it leads to the same place. Relays are not checked: they
  have no name in the mesh's DNS.

For a node in tranche `home`, each of the records `git.<mesh_domain>`, `x.git.<mesh_domain>` and
`git.edge.<mesh_domain>` (`edge` being a tranche) holds the name `git`; `x.git.home.<mesh_domain>` does
not. The rule is applied to **new** names, at enrollment (02), here, on the account page and in
`master node rename`, which alone says what the reason is. A node that has such a name already keeps
it, also when the record is made after it, and answers for the short name as before; the coordinator
tells its operator (`master dns set`, `master status`; 13), not the node. A replacement coordinator
MUST refuse such a new name (04 §5.1 has the rule as a procedure). A client needs nothing for it: it
sees the refusal of a taken name.

**What the rename changes** (`master/coord/rename.go:65-81`, `core/model/model.go:477-537`):

- the node's `name`; its id, keys, owner, tranche and mesh addresses stay;
- its certificates are **retired at once**: expired entries are dropped, and every unexpired
  node certificate on record (the current one, the previous one and any other) and every
  unexpired service certificate move to `revoked_certs`; `service_certs` is emptied
  (13 §13.2.8). They name the old FQDN. **(v0.5.18)** The old name is free from this commit on
  for the **same owner's** nodes only; from every other owner's nodes it is held for 24 hours
  (`held_names` on the node's row, 13 §13.2.8; `master/coord/rename.go:77-79`), because the host
  may still answer to it that long (09 §3.6). The node itself may take a name back that it gave
  up, at once. Up to v0.5.17 any node could take the old name right away, by enrollment or by a rename. The retired serials appear in
  `revoked_serials` (maps, gate configurations, relay syncs) until they expire;
- the commit changes the `node` table, so it raises the map version (§5.5), and every node
  whose map content changed is sent a new map: the node's peers see it under its new name and
  FQDN, and the old name no longer resolves (04 §7.7).

### 12.3 What the node does afterwards

After a rename that changed the name, the certificate the call was made with is renew-only
(§2.3 step 3: it is the current one, retired). So:

- every call but `renew` is answered **409**
  `this node certificate is expired or superseded; renew the node certificate`, and the
  connection the call was made on is an anonymous one within 30 s (§2.1);
- the node MUST renew (§7). This renewal is never "not due" (§7 step 3: the presented
  certificate is retired and its SAN is not the current FQDN), but it takes a token of the
  renewal bucket (burst 3, one per hour) like any other, which is why renames are held well below
  that (§12.2 step 5.9);
- the renewed certificate's single DNS SAN is the new FQDN. The node stores the chain and the
  FQDN, makes new connections to the coordinator with it and registers with its relays again,
  exactly as after any renewal (§7.1);
- the node's service certificates are revoked and name the old FQDN: whoever needs one asks
  for it again (§8), under the new name. What the managed sshd and the host certificate do
  after a rename is in 09 §3.6.

A node SHOULD renew as soon as the rename is answered. One that does not is not locked out:
its next call (the next sync at the latest) gets the 409, which it MUST answer by renewing
anyway (§2.3). A node renamed by an admin or on the account page learns of it the same way, or
from a map whose `self.fqdn` is not among its certificate's names (§7.1): a request is judged
by `nodeAuth` once, when it arrives, so a sync that is waiting in its long-poll when the rename
commits is woken by the commit and answered with the node's map as it is then, under the new
name (`master/coord/renew.go:220-272`, `master/coord/nodeapi.go:260-469`).

**A repeated rename.** If the answer to a rename is lost, the node cannot tell whether it was
made. Repeating the call is safe: if the rename was made, the repeat is first answered 409
(the certificate is retired; the 409 comes from `nodeAuth` and takes no rename token), the node
renews, and the repeat with the new certificate is answered 200 with `old_name` = `name`,
having taken the second token of step 2 and, since v0.5.22, none of step 5.9.

**A 429 (normative).** A client MUST NOT repeat the call before `Retry-After` is over, and SHOULD show the
person who asked the text, which says what the limit is about; it MUST NOT take a 429 for "the name is taken",
and nothing about the node has changed. `Retry-After: 3600` in step 5.8 is a guess, not a promise: what makes
room is that certificates expire, up to 7 days later.

**Upstream client** (`client/daemon/rename.go:16-59`, `client/control/control.go:577-585`,
`client/daemon/sync.go:500-618`). `Daemon.Rename(name)`:

1. checks `name` with the same rule as step 5.6 (`validate.NodeName`) and returns its text
   without calling the coordinator;
2. needs the tunnel up (else `the tunnel is down (subspace up)`);
3. makes the call with a **20 s** deadline through the wrapper every node call uses (§7.1: a
   409 is answered by a renewal and the call repeated; a 401 from a control client replaced
   meanwhile is repeated once);
4. on **404 or 405** returns
   `the coordinator can't rename nodes yet (it is older than this client); ask an admin (master node rename)`;
   any other error is returned as it is (a 429's `Retry-After` is not waited out: the command
   fails and the person asks again later);
5. if `old_name` = `name`, is done: there is nothing to renew;
6. otherwise sets the name in its state (the name it would enroll under, should it enroll
   again; written with the state's next save, which the renewal makes) and **renews at once**,
   with a **60 s** limit on the renewal as a whole (45 s for its call, §6.4), on the control
   client that made the rename call. If another renewal replaced that client meanwhile, there
   is nothing left to do (§7.1, one renewal at a time);
7. if the renewal fails, logs
   `renaming: the node certificate could not be renewed yet; the next call renews` and
   reports the rename as made but not yet renewed; the next call's 409 renews.

The local command, who may run it and what it prints are in 12 §12.1.17.

### 12.4 Status summary

| Status | Body | When |
|---|---|---|
| 200 | `RenameResponse` | the node has the name: renamed now, or it had it already (`old_name` = `name`) |
| 400 | error | body not valid JSON (including empty, over 1 MiB, or not received within 15 s); or `name` is not a name a node may take (§12.2 step 5.6) |
| 401 | error | §2.3: no certificate, or one that is not on record for the node |
| 403 | error | the caller is a relay or a gate host; the node is not active; the name is taken (the owner's own node, or anything else: a name held from other owners for 24 h (v0.5.18) and one held by an operator's DNS record (v0.5.19) included); the node no longer exists |
| 409 | error | renew-only certificate (§2.3 step 3), which includes every call after a rename until the node has renewed; or caller not strict |
| 421 | error | `-node-api-mesh-only` and the request did not use the mesh SNI (§2.1) |
| 429 | error, `Retry-After` | the node called more than twice in 2 hours (§12.2 step 2); it was renamed more than twice in a day, or its owner's nodes 120 times and then more than once in 2 hours, the account page's renames counted (step 5.9); no room for the certificates it would need again (step 5.8, `Retry-After: 3600`); the journal budget of the owner's nodes (§8.1, `Retry-After: 900`) |
| 500 | error | the store could not commit |
| 404 | plain text | a coordinator from before v0.5.15 (§3) |
