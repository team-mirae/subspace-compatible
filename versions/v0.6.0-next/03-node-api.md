<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 03 — Node API (`/api/v1/...`)

Release: **v0.6.0-next** (upstream commit `fded081`, branch `next`, no tag). Copyright (c) 2026,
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

Citations are `path:LINE` relative to commit `fded081` (branch `next`). v0.6.0-next has no
compatibility with v0.5.x (§9).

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
  (plain `json.Unmarshal`, no `DisallowUnknownFields`) (`master/coord/nodeapi.go:67-73`,
  `client/control/control.go:233`). Implementations MUST ignore unknown fields so that
  later releases can add fields. Optional features of the sync exchange are negotiated by
  capability names (§5.1.1); unknown capability names MUST be ignored too.
- Identifiers: node, user and tranche ids are 26-character lowercase RFC 4648 base32
  strings without padding (16 random bytes) (`master/db/db.go:276-282`). Clients MUST
  treat them as opaque strings.
- Placeholder names: `control_host`, `mesh_domain`, `gate_domain`, `relay_domain` as in
  [00-overview.md](00-overview.md).

---

## 2. Transport

### 2.1 TLS and the coordinator's mesh TLS identity

The node API is served on the same HTTPS listener as the web UI, at `https://control_host/`
(default port 443), under **two server certificates chosen by TLS SNI**
(`master/cmd/master/main.go:376-443`, `master/coord/meshtls.go`, `core/api/coordtls.go:27-67`):

| SNI | Certificate | Used by |
|---|---|---|
| `master.<mesh_domain>` (case-insensitive; `api.CoordinatorServerName`) | the **mesh TLS certificate**, issued by the mesh root | enrolled nodes, relays and gate hosts: every call but enrollment and `root.pem` |
| anything else (normally `control_host`) | the publicly trusted certificate for `control_host` (ACME or operator-supplied; 01-pki.md) | browsers, enrollment (02 §3.1), `GET /api/v1/root.pem` |

Coordinator requirements:

- The coordinator MUST offer TLS 1.3 and ALPN `h2` and `http/1.1`. It accepts **TLS 1.3 only**
  (`MinVersion` TLS 1.3) (`master/cmd/master/listen.go:51-56`, `master/cmd/master/main.go:390`).
- It MUST answer a ClientHello whose SNI is `master.<mesh_domain>` with a certificate that
  chains to the mesh root and has DNS SAN `master.<mesh_domain>` and EKU `serverAuth`. Upstream
  issues it directly from the root (chain sent: `[leaf]` only; the root is the client's anchor):
  ECDSA P-256 key generated in memory and never stored, subject `CN=<name>, O=subspace`,
  KeyUsage digitalSignature, validity `now − 5 min` to `min(now + 30 days, root NotAfter)`
  (`master/ca/ca.go:509-543`). It is issued before the listener opens (`master serve`
  refuses to start if that fails) and re-issued by the hourly maintenance job when 10 days
  (a third of its lifetime) or less remain (`master/coord/meshtls.go:33-54`); a restart
  always issues a new one (13 §13.8).
- The mesh name is `"master." + mesh_domain` (any trailing dot of `mesh_domain` removed;
  `api.CoordinatorLabel = "master"`, `core/api/coordtls.go:29-35`). `master` is a reserved
  label (`core/validate/validate.go:18`), so no node, tranche or service can take that name.
- Both names reach the same handlers; client-certificate rules (§2.2) are identical.
- **`master serve -node-api-mesh-only`** (default off; the live deployment runs without it):
  every request whose path starts with `/api/v1/node/` or equals `/api/v1/relay/sync` and that
  did not arrive with the mesh SNI is answered **421 Misdirected Request**,
  `Content-Type: application/json`, body
  `{"error":"the node API is served only under the mesh certificate (master.<mesh_domain>); update this client"}`
  and a newline, before any other processing (`master/coord/meshtls.go:87-109`). Enrollment and
  `GET /api/v1/root.pem` are never restricted. A client built to this contract always sends the
  mesh SNI and never sees it.
- **Connection pools** (`master/cmd/master/listen.go:58-129`,
  `core/ratelimit/conn.go:15-71,189-222,269-573,614-811,813-897`,
  `core/ratelimit/stall.go:31-77`, `master/coord/renew.go:91-120`; flags at
  `master/cmd/master/main.go:264-267,365-366`). The HTTPS listener (and the port-80 listener)
  keeps three pools of TCP connections. Every connection starts **pending** (accepted, first
  request still to come); at its first request it is classified once. It goes to the **node
  pool** only if its TLS handshake ended with a client certificate that is, at that moment, the
  **current** certificate of a node still on record (standing *current*, §2.3 step 3: not
  expired, not retired, not renew-only, node not deleted; `ConnNode`) and there is room for it
  (pool total, per client address, and at most **8** node-pool connections per node, wherever
  they come from). Every other connection (browsers, clients that enroll, a node presenting a
  renew-only or unknown certificate, a node over its 8) is **anonymous**. A presented
  certificate that does not verify has already failed the handshake (§2.2), and each call is
  still judged by `nodeAuth` (§2.3); the pool decides only how long the connection may live.

  | Pool | Total (flag, default) | Per client address (flag, default) | Expiry |
  |---|---|---|---|
  | node | `-max-conns` **1024** | `-max-conns-per-client` **64**; at most 8 per node | none but the server's `IdleTimeout` (2 min); never displaced |
  | anonymous | `-max-anon-conns` **1024** | `-max-anon-conns-per-client` **8** | closed after **15 s** without a request, at its **first idle moment after 60 s**, after **5 min** whatever it is doing, and as soon as one write of a response to it has made no progress for **15 s** (the client takes none of it; a request that waits before it answers, a long-poll, is not timed while it waits) |
  | pending | a quarter of the anonymous total, at least 16 (**256**) | the larger of the two per-client limits (**64**) | closed when no first request came within **15 s** |

  - "Per client address" counts an IPv4 address or an IPv6 /64; an IPv6 /56 gets twice as many,
    an IPv6 /48 or an IPv4 /24 four times. A 6to4 (`2002::/16`) or NAT64 (`64:ff9b::/96`)
    address counts as the IPv4 address it carries (`core/ratelimit/ratelimit.go:99-134,163-178`).
  - **New connections are rate limited** per client address: a burst of
    `max(64, -max-conns-per-client)`, then one every 125 ms (8 a second); four times that per
    /24 or /48. A connection over the rate is closed as soon as it is accepted, before the TLS
    handshake, and displaces nobody.
  - A full **anonymous** pool makes room instead of refusing: the newcomer replaces the
    longest-idle connection; if none is idle, the oldest active one past 60 s of age; failing
    that, the oldest connection of the network (/24 or /48 first, then narrower) that holds the
    most anonymous connections, if the newcomer's own network would hold fewer even with it
    counted. When it is a client's own limit that is reached, only that client's connections
    are candidates.
  - A full **pending** pool makes room from the network (widest prefix first) holding the most
    pending slots, and within one address from a connection that has sent nothing yet, then the
    oldest; the newcomer must hold fewer there than the one that gives way, even counted. Between
    two networks that hold as many, the one that has lately opened more pending connections
    that held their slot gives way (a count per network halving every 10 minutes; a connection
    that makes its first request is taken back off the count by the share of 2 s it did not
    spend pending; 262 144 networks are remembered); on a full tie the newcomer is refused. A
    pending connection older than 5 s gives way to anyone.
  - A quarter of the pending pool (**64** by default) is kept for addresses that hold a
    node-pool connection or held one within the last hour; other connections can't take those
    slots. An address counts for this for the last 4 addresses of each node, and one owner's
    nodes together keep at most `max(16, min(number of its nodes, 32))` such addresses. The list
    is saved in `node-addrs.json` in the data directory and read back at start.
  - One HTTP/2 connection carries at most **32** concurrent streams (`MaxConcurrentStreams`),
    request headers are limited to 64 KiB, and the listener uses a 60 s TCP keep-alive. A full
    pool is logged once a minute as `connection pool full`.

  A client MUST treat a connection that is closed on arrival, or closed between requests, like
  any other network error, and MUST retry on a new connection (§6.1). A node SHOULD present its
  client certificate in the handshake on every connection (as every upstream node does) and use
  one connection for all its calls (HTTP/2): every node behind one public address needs a slot of
  that address's 64, and a node never needs more than 8. A node whose certificate is renew-only
  (§2.3) is served on an anonymous connection: its `renew` call is short and fits, and the new
  control client it then makes with the renewed certificate (§7.1) lands in the node pool.
  Anonymous calls (enrollment, `root.pem`) MUST NOT rely on a connection staying open for more
  than 15 s idle or 5 min in all, and MUST read their responses promptly; an enrollment poll
  (02) is a short request on a fresh or reused connection.

Client requirements:

- **Enrolled** (all endpoints except enrollment and `root.pem`): a node or relay MUST dial
  `control_host` (the `server` URL it enrolled with), send SNI `master.<mesh_domain>`, and
  verify the server certificate **only** against the mesh root it pinned at enrollment (02 §4.3)
  — never against the system roots or the `--ca` file. `mesh_domain` is taken from the pinned
  root's single permitted DNS name constraint; a root without exactly one fails with
  `api: pinned root is not a subspace root CA (no single permitted mesh domain)`
  (`core/api/coordtls.go:37-67`, `client/control/control.go:116-127`,
  `relay/coordclient/coordclient.go:84-95`). `ForceAttemptHTTP2: true`
  (`client/control/control.go:136`). The pinned configuration has TLS MinVersion **1.3**, so
  that the node certificate (which names the node, its owner and its tranche) is never sent in
  clear (`core/api/coordtls.go:63-66`). A client MUST NOT present its node certificate over
  TLS 1.2.
- **Enrollment** and `root.pem`: as 02 §3.1 (system roots plus optional `--ca`, SNI
  `control_host`; `client/control/control.go:97-114`; the client's first-contact configuration
  has MinVersion TLS 1.3, the relay's 1.2, `relay/coordclient/coordclient.go:65-66`; the
  coordinator accepts only 1.3 either way).
- **Exit nodes.** While the client sends its internet traffic through an exit node (04 §12.7,
  05 §12), its routes send every IPv4 address into the mesh interface. Its connections to the
  coordinator MUST NOT follow them: the upstream client pins every socket it opens to the
  coordinator (and to relays, and its WireGuard and PQ sockets) to the physical interface that
  has the default route (`IP_BOUND_IF` on macOS, `SO_BINDTODEVICE` on Linux; the dialer's
  `Control: bypass.Control`, `client/control/control.go:134`, `client/bypass/bypass.go:1-10`),
  and makes a new control client whenever the exit is turned on or off or the network changes
  (§6.5).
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
  (`master/coord/renew.go:65-89,121-139`). (Go's own "verify if given" would refuse every
  expired certificate in the handshake, before the renewal that could replace it is heard.)
- A node MUST present its node identity certificate chain `[leaf, tranche intermediate]`
  (exactly the `cert_chain` it received from enrollment or renewal) with its ECDSA P-256
  identity key (`client/daemon/sync.go:91-111`). The intermediate MUST be sent; the
  server only holds the root. The same client certificate is presented under either SNI
  (§2.1).
- **Interop note:** because verification happens in the TLS handshake, a presented
  certificate that is not yet valid, not chained to the root, lacks the `clientAuth` EKU, or
  expired more than **30 days** ago makes the **handshake fail** (TLS alert, no HTTP response)
  rather than produce a 401. A certificate that expired at most 30 days ago
  (`model.RenewGrace`, `core/model/model.go:426-429`) and verified a second before its own
  `NotAfter` passes the handshake; whether it is then good for anything is decided per request
  (§2.3).
- Enrollment endpoints and `GET /api/v1/root.pem` are called *without* a client
  certificate (the upstream client uses a separate, unpinned `control.Client` with no
  certificate for enrollment, `client/daemon/daemon.go:1200`).

### 2.3 Node authentication (`nodeAuth`)

Every endpoint marked "node" in §4 runs this check before its handler
(`master/coord/renew.go:214-266`). The rules exist so that none of four ordinary events locks
a node out: a renewal whose answer was lost, a week switched off, a coordinator restored from a
backup, and a request sent with the old certificate just as the new one is issued. The
coordinator MUST implement:

1. If the request carries no peer certificate → **401** `{"error":"node certificate required"}`.
2. Verify `PeerCertificates[0]` against the root pool with `PeerCertificates[1:]` as
   intermediates, at the coordinator's current time, requiring EKU `clientAuth`; then parse
   the node identity from the subject (Organization exactly `["subspace node"]`,
   `serialNumber` = node id, OU `owner=<user id>`, OU `tranche=<tranche id>`; all three
   non-empty) (`master/ca/ca.go:589-603`, `core/api/api.go:623-639`). If that fails and the
   leaf's `NotAfter` is in the past by at most 30 days (`RenewGrace`), verify again as of
   `NotAfter − 1 s` (the intermediate may have ended too by now); if that succeeds the
   certificate counts as **expired** (`master/coord/renew.go:121-139`). Any other failure →
   **401** `{"error":"node certificate not valid"}` (in practice the handshake has already
   failed, §2.2).
3. Look the node up by the subject's node id and judge the certificate's **standing** against
   the node's record (`master/coord/renew.go:159-186`; the record's fields are in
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
   | not on record, but *adoptable*: the store was restored from a backup at most 7 days ago, the leaf's `NotAfter` is later than the recorded `node_cert_not_after`, its `owner=` and `tranche=` equal the node's, and its single DNS SAN is the node's current FQDN (`master/coord/renew.go:193-212`) | **renew-only** (the renewal adopts it, §7 step 4) |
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
   call but `renew` gets the 409 of step 3 before any strictness check.)
5. **First use of a renewed certificate.** When the caller is authenticated with
   `node_cert_serial`, a `prev_cert_serial` is on record and `prev_cert_until` is more than
   1 minute (`renewOverlap`) away, the coordinator sets `prev_cert_until = now + 1 min` in a
   commit of its own (audit action `node.renew.used`, actor as in §7 step 4) before running the
   handler (`master/coord/renew.go:246-263,279-298`). So the certificate a renewal was asked
   with keeps authenticating **every** call until the new one is first used and one minute
   longer (for requests already on their way), or until it expires, whichever is first.

What the rules mean for a client (normative for clients):

- **401 is final for that certificate**: the node was deleted, or the certificate is not on
  record for it. A client MUST fail closed (§6.1).
- **409 on any call means "renew, then repeat the call"** (the certificate is good for renewing
  only: expired, superseded by one already in use, or retired because the node's owner, tranche
  or name changed). A client MUST answer a 409 from any node endpoint by calling `renew` (§7)
  and then repeat the call; the upstream client does it for every call
  (`client/daemon/sync.go:533-561`).
- A renewal may be repeated with the same certificate; it returns the same new certificate
  (§7 step 2).

`nodeAuth` does **not** look at node status, owner status or key expiry. Those are
checked per endpoint (§4). The per-node rate limits of §3.1 run right after `nodeAuth`, before
any of the endpoint's own checks.

Node status effects ("active" means `policy.Snapshot.Active`: node status `active`, owner
exists with status `active`, and coordinator time strictly before `key_expires_at`;
`core/policy/policy.go:144-150,173-177`):

| Caller state | sync | renew | service-cert | ssh-cert / ssh-host-cert / gate | release, release files |
|---|---|---|---|---|---|
| active, strict, current certificate | 200 full map / 204 | 200 when due, else **429** (§7) | 200 | per 09/11 | per 10 |
| not active (quarantined, disabled, owner suspended, key expired), strict, current certificate | 200 **quarantined map** / 204 | 429 when not due, else 403 | 403 | 403 | allowed (per 10) |
| not strict (transferred/demoted), current certificate (only if the change was made without retiring the certificates; never by the `master` admin commands) | **409** | 200 if active, else 403 (never "not due") | 409 | 409 | allowed |
| renew-only certificate (expired ≤ 30 days, superseded, retired by transfer, demotion or rename, adoptable after a restore) | **409** | 200 if active (the earlier answer again where §7 step 2 applies), else 403; never "not due" | 409 | 409 | **409** |
| relay-tranche node | **403** | as the rows above | 403 | per 09/11 | allowed |
| deleted, or a certificate not on record for the node | 401 | 401 | 401 | 401 | 401 |

Any endpoint can additionally answer **429** when the node's bucket for it is empty (§3.1),
whatever its state (except the 401 and 409 cases that `nodeAuth` answers first).

---

## 3. Common request/response handling

- **Methods and routing.** Routes are registered with Go 1.22+ `http.ServeMux` method
  patterns (`master/coord/nodeapi.go:29-45`). A request to a known path with the wrong
  method gets **405** with an `Allow` header and the plain-text body
  `Method Not Allowed`; an unknown path gets **404** with plain-text
  `404 page not found`. These bodies are not JSON.
- **Request bodies.** The coordinator reads at most `MaxRequestBody` = 1 048 576 bytes
  (1 MiB) of the body (`core/api/api.go:48`, `master/coord/nodeapi.go:63-89`). A longer body
  is **silently truncated**, which then fails JSON parsing → 400. An empty body also fails
  parsing → 400 on endpoints that read a body (`gate` accepts an empty body, §4). `Content-Type`
  is not checked; clients SHOULD send `Content-Type: application/json` (the upstream client
  does, `client/control/control.go:212`). The whole body MUST arrive within **15 s** of the
  handler starting to read it (`bodyReadTimeout`); a body that stalls fails the read → 400
  `malformed request`. Endpoints that do not read
  a body (`renew`, `release`, release files) are not affected.
- **Success bodies** are a single JSON value followed by a newline (Go
  `json.Encoder.Encode`), `Content-Type: application/json`
  (`master/coord/nodeapi.go:47-51`).
- **Error bodies** (every non-2xx produced by the node API itself) are
  `Content-Type: application/json` with

  | JSON | Type | Required | Meaning |
  |---|---|---|---|
  | `error` | string | yes | human-readable message; not a stable machine code |

  (`core/api/api.go:597-600`, `master/coord/nodeapi.go:53-55`). Clients MUST branch on the
  HTTP status, not on the message text.
- **Headers on every response** (added by the web layer, `master/web/web.go:241-253`):
  `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store`, `Cross-Origin-Opener-Policy: same-origin`,
  `Permissions-Policy`, and `Strict-Transport-Security: max-age=63072000` when the origin
  is HTTPS — except the 421 of `-node-api-mesh-only` (§2.1), which is written outside the web
  layer. Informative for clients. Answers to `sync` also carry `Subspace-Sync-Caps` (§5.1.1).
- **Server timeouts:** `ReadHeaderTimeout` 10 s, `IdleTimeout` 2 min; no read/write
  timeout (long-polls hold the response open; bodies have the 15 s deadline above)
  (`master/cmd/master/listen.go:37-41`).
- **Rate limiting:** see §3.1. **Every** node endpoint is rate limited per node. Clients MUST
  still follow the backoff in §6.
- **Response size limits on the client:** the upstream client reads at most **64 MiB**
  (67 108 864 bytes) of any JSON response (`maxAnswer`, `client/control/control.go:56-60`) and
  1 MiB for `ssh-cert` (`client/control/control.go:480`). An answer one byte longer fails with
  `control: the coordinator's answer is larger than 64 MiB` instead of being cut off and failing
  to parse (`client/control/control.go:186-201`). With the sx1 KEM keys (1701 bytes, 2268
  base64 characters) a peer that carries its key in full is about 3 kB of map JSON, and the map
  JSON is base64-encoded once more inside `SignedNetMap` (§5.6), so about 4 kB of response per
  peer. A client MUST read a map answer of the size its mesh produces (upstream: up to
  64 MiB, some 16 000 peers).

### 3.1 Per-node rate limits

Every node call is rate limited **per node id** (the certificate's `serialNumber`), with an
in-memory token bucket per (class, node) (`master/coord/limits.go:20-74,182-244`,
`master/coord/nodeapi.go:33-44,153-160`, `core/ratelimit/ratelimit.go:18-97`). A bucket starts
full (`burst` tokens), refills continuously at one token per `every`, and each call takes one
token:

| Endpoint | Class | Burst | Refill: one token every |
|---|---|---|---|
| `POST /api/v1/node/renew` | renew | 3 | 1 h |
| `POST /api/v1/node/ssh-host-cert` | host cert | 10 | 10 min |
| `POST /api/v1/node/service-cert` | service cert | 10 | 5 min |
| `POST /api/v1/node/ssh-cert` | SSH cert | 30 | 2 s |
| `POST /api/v1/enroll/start` (per client address and network, 02 §3.6) | enroll start (tiered) | 10 (a new address starts with 3) | 20 s; a /56 twice, a /48 or IPv4 /24 four times the burst, start and rate |
| `POST /api/v1/relay/sync` | relay sync | 30 | 2 s |
| `POST /api/v1/node/sync` (requests) | sync | 100 | 2 s |
| `POST /api/v1/node/gate` | gate config | 20 | 5 s |
| `POST /api/v1/node/release` | release | 10 | 1 min |
| `GET /api/v1/node/release/…` (each request, range requests included) | release file | 6 | 30 min |

- A refused call gets **429** with header `Retry-After: <ceil(seconds until the next token)>`
  and `{"error":"too many requests; try again in <n>s"}`; the endpoint's own checks (including
  409 for a non-strict caller) are not reached.
- The token is taken even if the call then fails for another reason (403, 409, 400, a 429 "not
  due" renewal, a 428 touch request, a 428 "report needed" sync).
- At most 20 000 keys per class are tracked; the least recently used is forgotten (which only
  loosens its limit). All buckets are lost on a coordinator restart.

Further buckets pace `sync` without ever refusing a request
(`master/coord/limits.go:52-65`, `master/coord/coord.go:529-570`):

| What | Class | Burst | Refill | Effect when empty |
|---|---|---|---|---|
| network maps **built** for one node (§5.4) | sync map | 30 | 3 s | the request waits inside its long-poll until a token is there, then gets the map that is current by then |
| **changes** to what a node reports about itself that reach other nodes' maps (§5.3 step 5) | sync change | 20 | 30 s | the change is held back: the coordinator keeps the node's previous report (only `last_seen` moves) until a later sync of the node finds a token |
| a new **`instance` or `client_version`** in a node's report (each has every peer that may open connections to the node start a new key exchange) | sync identity, per node | 5 | 5 min | both are held at their old values in maps; the rest of the change goes through |
| changes of **all nodes of one owner** together, on top of the per-node bucket | sync owner, per owner | 100 | 2 s | as for "sync change": the node's previous report is kept |

A sync is also subject to the "one long-poll per node" rule of §5.4.

A replacement coordinator SHOULD limit these calls similarly; the numbers above are what
upstream clients are known to stay within in normal operation (renewal ≈ once every 4 days,
host certificates on daemon start and sshd changes, service certificates on
`subspace cert issue`, one sync per map received or per 55 s, one gate poll per 55 s per gate
node, six ranged requests per update at most). Clients MUST treat 429 as transient and MUST NOT
call again before the `Retry-After` it carries has passed.

**`Retry-After` on the client.** The upstream control client reads `Retry-After` from every
non-2xx answer: whole seconds (a value ≤ 0 counts as none) or an HTTP date (RFC 9110
§10.2.3; one in the past counts as none), capped at **2 hours** (`maxRetryAfter`); an
unreadable value counts as none (`client/control/control.go:143-182,244`). Every wait after a
failed call is then at least that long: the sync loop's (§6.1), the renewal retry (§7.1), and
enrollment polling (02), which retries a poll that got no answer, a 429 or a 5xx after a wait
doubling from the poll interval up to 30 s, or as long as `Retry-After` asks if that is longer
(`client/control/control.go:269-314`).

---

## 4. Endpoint index

| Method | Path | Auth | Request | Success | Other statuses | Spec |
|---|---|---|---|---|---|---|
| POST | `/api/v1/enroll/start` | none | `EnrollStart` | 200 `EnrollStartResponse` | 400, 403 (cross-site `Origin`), 429, 503 (pending table full, `Retry-After`) | 02 |
| POST | `/api/v1/enroll/poll` | none | `EnrollPoll` | 200 `EnrollResult` | 202 pending, 403 denied, 410 expired/unknown, 400, 500 | 02 |
| GET | `/api/v1/root.pem` | none | — | 200 PEM (`application/x-pem-file`) | — | 01/02 |
| POST | `/api/v1/node/sync` | node, strict | `SyncRequest` | 200 `SignedNetMap`; 204 | 400, 401, 403, 409, 421, **428** report needed, 429, 500 | **§5** |
| POST | `/api/v1/node/renew` | node, incl. renew-only certificates (strict not required) | `{}` (ignored) | 200 `CertResponse` | 401, 403, 421, **429** (rate limit or not due) | **§7** |
| POST | `/api/v1/node/service-cert` | node, strict | `ServiceCertRequest` | 200 `CertResponse` | 400, 401, 403, 409, 421, 429 | **§8** |
| POST | `/api/v1/node/ssh-cert` | node, strict | `SSHCertRequest` | 200 `SSHCertResponse` | **428** touch needed, 400, 401, 403, 409, 421, 429, 500 | 09 |
| POST | `/api/v1/node/ssh-host-cert` | node, strict | `SSHHostRequest` | 200 `SSHHostResponse` | 400, 401, 403, 409, 421, 429, 500 | 09 |
| POST | `/api/v1/node/gate` | node, strict, gate tranche | `GateConfigRequest`, `{}` or empty | 200 `GateConfig`; 204 (long-poll) | 400, 401, 403, 409, 421, 429, 503 | 11 |
| POST | `/api/v1/node/release` | node | `{}` (ignored) | 200 `ReleaseResponse` | 401, 404 none published, 409, 421, 429, 500 | 10 |
| GET | `/api/v1/node/release/{version}/{platform}/{name}` | node | — | 200 binary (`application/octet-stream`; gzip-encoded when the request accepts it and has no `Range`, else Go `http.ServeContent`, so also 206 for `Range`, 304 for `If-Modified-Since`/`If-None-Match`, 416, and `HEAD`) | 401, 404, 409, 421, 429 | 10 |
| POST | `/api/v1/relay/sync` | node, strict, relay tranche | `RelaySyncRequest` | 200 `RelaySyncResponse`; 204 | 400, 401, 403, 409, 421, 429, 503 | 08 |

421 appears only with `master serve -node-api-mesh-only` and a request not under the mesh
SNI (§2.1). 429 is the per-node rate limit (§3.1) on every node endpoint, and on `sync` and
`gate` also "replaced by a newer request" (§5.4). 409 on any node endpoint but `renew` also
means a renew-only certificate (§2.3).

Sources: `master/coord/nodeapi.go:29-45`, `core/api/api.go:35-51,422,692`; handlers in
`master/coord/{nodeapi,renew,ssh,gate,release,relay}.go`. Status details for referenced
endpoints, for the index only:

- `ssh-cert` (`master/coord/ssh.go:199-377`): 409 not strict; 400 malformed JSON, bad
  `public_key`, or a `principal` that is not a POSIX login name; 403 `gate nodes get no SSH
  certificates` for a caller in a gate tranche (checked before anything else,
  `master/coord/ssh.go:232-238`), target unknown or not visible (one answer for both), policy
  denies, or principal not granted (a superadmin's own device in a level-0 tranche is granted
  every login, 04 §2.7);
  **428** with an `SSHCertResponse` carrying `approve_url` and `approval` when a key touch
  is required and not yet approved (this 428 body is *not* an error object; at most 16
  pending touch approvals per calling node, the oldest dropped first, 09); **409**
  `calling node has no mesh address` (only for a caller without a mesh address, after
  policy has allowed it); 500 CA missing or signing failure.
- `ssh-host-cert` (`master/coord/ssh.go:441-492`): 409; 400 malformed or bad host key;
  403 node not active; 500 CA missing/signing. The response carries `fqdn` (09).
- `gate` (`master/coord/gate.go:67-135`): 409; 503 `route assertion key not ready`; 400
  `malformed request` (a body that is neither empty nor JSON); 403 unless the caller is an
  **active** node in a **gate** tranche. The request may carry `GateConfigRequest`
  (`core/api/api.go:694-709`):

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
- `release` / release files (`master/coord/release.go:393-443`): no strict or status
  check beyond `nodeAuth`; 404 when nothing is published or the file is not found. A file is
  answered with `Content-Encoding: gzip` (and `Vary: Accept-Encoding`) when the request
  has `Accept-Encoding: gzip`, no `Range`, and the release was published with a compressed copy
  (10).
- `relay/sync` (`master/coord/relay.go:363-422`): 409; 503 `relay ticket key not ready`;
  400; 403 unless an active relay; a simple long-poll (answers when
  `version != known_version`, else 204 at the deadline), waking on store commits and expiry
  instants. Its `version` is a digest: equality only (08).

---

## 5. `POST /api/v1/node/sync`

The node's long-poll for its network map. It doubles as the node's state report
(endpoints, ports, observed peer addresses, versions).

### 5.1 Request: `SyncRequest` (`core/api/api.go:113-164`)

| JSON | Type | Encoding | Presence | Meaning |
|---|---|---|---|---|
| `known_version` | uint64 | number | always | `version` of the map the node currently applies; `0` = none |
| `endpoints` | []AddrPort | strings | omitempty | the node's own local candidate addresses, **in preference order** |
| `wg_port` | uint16 | number | always | the node's WireGuard UDP listen port |
| `pq_port` | uint16 | number | always | the node's key-exchange (keyx, 06) UDP port (upstream client: `wg_port + 1`). The coordinator keeps it only if it is `wg_port + 1`, or ≥ 1024 and ≠ `wg_port` (§5.3) |
| `ssh_port` | uint16 | number | omitempty | port of the daemon's managed sshd on the mesh address; 0/absent = not running. The coordinator keeps it only if it is 22, 822 or ≥ 1024 (§5.3) |
| `observed` | []ObservedEndpoint | objects | omitempty | where this node currently sees its peers (§5.2). An observation only *confirms* an address the peer reported itself and adds none (04 §6.2) |
| `mapped` | []AddrPort | strings | omitempty | this node's public mapping(s) as relays report them (userspace datapath only) |
| `nat` | string | — | omitempty | `""`, `"none"`, `"endpoint-independent"`, `"symmetric"`, `"unknown"` |
| `client_version` | string | — | always | the client's build version (`git describe`): a release `vX.Y.Z`, or a build after one such as `"v0.5.14-16-gfded081"` (every `next` build is the latter, `scripts/deploy-next.sh:43`) |
| `ssh_host_legacy` | bool | — | omitempty | `true` when the system sshd was configured by an old `subspace ssh setup-host` that accepts only plain-login SSH principals. The coordinator neither keeps nor uses it: SSH certificates never carry the plain login (09). Diagnostic only; a host that reports it needs `setup-host` run again. A new client MAY omit it |
| `datapath` | string | — | always | `"kernel"` or `"userspace"` |
| `os` | string | — | always | Go `GOOS`, e.g. `"linux"`, `"darwin"` |
| `arch` | string | — | always | Go `GOARCH`, e.g. `"amd64"`, `"arm64"` |
| `caps` | []string | strings | omitempty | optional sync features this client understands (§5.1.1) |
| `report_hash` | bytes | base64 (std, padded) of 32 bytes | omitempty | stands for all the report fields when they are what the coordinator last accepted from this node (§5.1.2) |
| `need_kem` | bool | — | omitempty | asks for every peer's static KEM key in full (§5.1.3) |
| `instance` | string | — | omitempty | a random token the daemon makes each time it brings the tunnel up (upstream client: 8 random bytes as 16 lowercase hex digits, `client/daemon/daemon.go:562-570`); part of the report. The coordinator passes it to the peers that may open connections to this node, and to the nodes that may use it as an exit node (`Peer.instance`, 04 §5.4 and §12.5), which re-key at once when it changes. A client SHOULD send one: without it its peers can't tell that it restarted, and (without `-withhold-from-old-clients`) reply-only peers are not trimmed for it (04 §5.2) |

`ObservedEndpoint` (`core/api/api.go:842-846`):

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
  "observed": [{"peer": "k2v6xq4m7b3nqz5wfh2c8r1t9y", "addr": "198.51.100.20:51820"}],
  "client_version": "v0.5.14-16-gfded081",
  "datapath": "kernel",
  "os": "linux",
  "arch": "arm64",
  "caps": ["kem-hash", "report-hash"],
  "instance": "5f0c2a9be41d7730"
}
```

#### 5.1.1 Sync capabilities

Optional features of the sync exchange are negotiated by name, in both directions
(`core/api/api.go:166-202`, `master/coord/nodeapi.go:171-173,180`):

| Name | Client lists it in `caps` when | Coordinator lists it in `Subspace-Sync-Caps` when |
|---|---|---|
| `kem-hash` | it keeps its peers' static KEM keys and accepts `mlkem_static_sha256` in place of a key it was sent before (§5.1.3) | it may send keys by hash |
| `report-hash` | it may send `report_hash` instead of an unchanged report (§5.1.2) | it reads `report_hash` |

- The coordinator MUST use a feature only with a client whose request lists it, and MUST
  ignore capability names it doesn't know. The upstream coordinator sets the response header
  `Subspace-Sync-Caps: kem-hash, report-hash` on every answer to a sync that got past the
  strictness check (200, 204, 400, 403, 428, 429 "replaced", 500; not on 401, on the 409s, on
  the rate-limit 429 or on 421).
- The header value is a comma-separated list; a receiver splits every header line at commas,
  trims spaces and compares names exactly (`api.HasCap`). Unknown names MUST be ignored.
- A coordinator that sends no such header (or an empty one) supports neither feature; a
  client MUST then send its report in full and expect every key in full.

#### 5.1.2 The report by hash

An idle node's report, with one observation per peer, is most of what it sends. A client that
lists `report-hash` MAY replace an unchanged report by its hash:

- **Digest.** `report_hash` = SHA-256 over the JSON encoding of the full `SyncRequest` with
  `known_version` set to 0 and `report_hash` and `need_kem` removed (`api.ReportDigest`,
  `core/api/api.go:204-212`). **Interop note:** the coordinator computes the digest it stores
  from the request **as it parsed it**, re-encoded by Go's `encoding/json`
  (`master/coord/nodeapi.go:209-210`): fields in the order of the table in §5.1, `omitempty`
  fields absent when empty/zero/false, no insignificant whitespace, addresses in Go's canonical
  text form (`netip.AddrPort`: IPv4 `a.b.c.d:port`, IPv6 `[x:…]:port` lower case and
  zero-compressed), strings with Go's escaping (`<`, `>`, `&`, U+2028 and U+2029 as `\u00XX` /
  `\u20XX`), unknown fields dropped. So the bytes hashed begin `{"known_version":0,` and, for
  the example above, are the example on one line without spaces and with `known_version` 0. A
  client whose digest differs from what Go would produce is never matched and is answered 428
  each time (harmless: it then sends the report in full, as below). `caps` and `instance` are
  part of the digest; the digest covers the report **as sent**, before the coordinator's own
  filtering (§5.3 step 4).
- **By-hash request.** The request then carries only `known_version`, `caps`, `report_hash`
  and, if needed, `need_kem`; every other field is absent
  (`client/control/control.go:368-369`). The coordinator looks up the report it last stored for
  the node (in memory; one per node, replaced by every full report); if its digest equals
  `report_hash` it proceeds as if that report had been sent again (§5.3 step 4, with the
  address of *this* request as `public`).
- **428.** If the coordinator holds no report with that digest (it restarted, or the last full
  report was another one) it answers **428** `{"error":"no report on record under this hash;
  send the report in full"}` (`api.SyncReportNeeded`, `master/coord/nodeapi.go:200-207`), and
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
  (`client/control/control.go:218-225,327-385`).
- **Repeated 428.** A coordinator that answers 428 twice in a row to by-hash requests (it may
  compute the digest differently) gets full reports for 15 minutes, 15 minutes longer for each
  further time in a row up to 16×; a by-hash sync that is answered resets the count
  (`client/control/control.go:50-53,375-380`).

#### 5.1.3 Static KEM keys by hash

A peer's static KEM public key (the sx1 keyx encapsulation key, 06 §2.4: ML-KEM-1024 ‖ P-521
point, **1701 bytes**, 2268 base64 characters; still carried in the JSON field
`mlkem_static_pubkey`) never changes for a node id and is most of a map. To a client that lists
`kem-hash`, the coordinator MAY send a peer
with `mlkem_static_sha256` (base64 of the 32-byte SHA-256 of the key, `api.KEMHash`) **in place
of** `mlkem_static_pubkey`, for peers whose key the node was sent in the map it holds
(04 §5.3). Transport-level rules (`core/api/api.go:214-239`,
`client/control/control.go:387-441`, `client/daemon/sync.go:381-423`,
`master/coord/nodeapi.go:267-280,333-354`):

- A client that lists `kem-hash` MUST keep, per peer node id, the KEM key it was last sent,
  and persist those keys next to the stored signed map (the stored map may itself name keys by
  hash; 12 §12.5.1). On receiving a verified map it fills in every peer that
  has no `mlkem_static_pubkey` but has `mlkem_static_sha256` from its kept keys, using a kept
  key **only if its SHA-256 equals the hash named**.
- If any such peer is left without a key, the client MUST NOT apply or store that map: it
  keeps the map it holds and syncs again with `need_kem: true` and the `known_version` it
  actually holds. The coordinator answers such a request with a map that carries every key in
  full (subject to the pacing of §5.4). If a map requested with `need_kem` still lacks keys, the
  upstream client records `the coordinator's network map names <n> ML-KEM keys by a hash this
  node holds no key for, also when asked for the keys; keeping the map held` and retries with
  the error backoff, still with `need_kem`.
- When a map is applied, the kept keys become exactly the keys of that map's peers (keys of
  nodes that are no longer peers are forgotten).
- The coordinator sends a key by hash only when all of these hold: the request lists
  `kem-hash`; the coordinator's record of the map it last sent this node has the request's
  `known_version` and lists that peer; and the request does not set `need_kem`. It treats a
  request as "the node lost its map" (and sends everything in full, §5.4) when the request does
  not list `kem-hash` although the map last sent named keys by hash (a client that dropped the
  feature but kept its stored map and that map's version).
- A client that does not list `kem-hash` always gets every key in full.

### 5.2 What a client sends (upstream behaviour; normative where marked)

Built anew for every sync (`client/daemon/sync.go:186-210`):

- `endpoints`: every address on every interface that is up and not loopback, excluding
  link-local, `100.64.0.0/10` (CGNAT/Tailscale) and IPv4 `/32` (point-to-point tunnel)
  addresses, each paired with `wg_port`; the address the OS uses as the source for the
  default route (UDP "connect" to `192.0.2.1:9`, from a socket pinned like the daemon's
  others while an exit node is in use, so that the exit routes don't make the mesh interface
  the answer) is moved to the front; then the list is cut to **8** entries
  (`client/daemon/daemon.go:870-911,1777-1790`). Order is the node's preference and the
  coordinator preserves it (§5.3).
- `observed`: for each WireGuard peer whose current endpoint is valid, not a relay
  virtual address, not loopback, and whose last handshake is at most **15 minutes** ago, one
  entry `{peer: <node id from the current map>, addr: <that endpoint>}`, **sorted by `peer`,
  then `addr`** (`client/daemon/daemon.go:1744-1775`).
- `mapped` and `nat`: only on the userspace datapath (from the relays, see 07)
  (`client/daemon/sync.go:206-208`). An upstream Linux node behind NAT uses the userspace
  datapath by default (02 §3.2), so it reports them too.
- `ssh_port`: the managed sshd's current port, 0 if not running.
- `ssh_host_legacy`: whether `/etc/ssh/sshd_config.d/50-subspace.conf` exists without an
  `AuthorizedPrincipalsCommand ` line (`client/sshd/sshd.go:677-687`).
- `caps`: `kem-hash` always, and `report-hash` added by the control client; `instance`: this
  session's token; `need_kem`: §5.1.3.
- A client MUST emit its report deterministically: the same state MUST give the same bytes on
  every sync (in particular `observed` in a canonical order, e.g. sorted by `peer`, then
  `addr`). Otherwise the report-by-hash of §5.1.2 never applies. (The coordinator sorts the
  observations it stores, §5.3, so a reordered list is not a change of live state.)

### 5.3 Coordinator processing (`master/coord/nodeapi.go:162-216`)

In this order:

1. If not strict → **409** `{"error":"node identity changed; renew the node certificate"}`
   (body not read).
2. Set the `Subspace-Sync-Caps` response header (§5.1.1). Parse the body (§3) → **400**
   `{"error":"malformed request"}` on failure.
3. If the caller's node is in the relay tranche → **403**
   `{"error":"relays are not mesh peers; use /api/v1/relay/sync"}`.
4. Establish the node's report. If `report_hash` is non-empty: the stored report with that
   digest, or **428** (§5.1.2). Otherwise read it from the request and store it, with its
   digest, for later by-hash syncs (`master/coord/nodeapi.go:376-412`,
   `master/coord/coord.go:599-621`). The node's live state is kept **in memory only** (not in
   the persistent store, not audited) (`master/coord/coord.go:126-144`):
   - `wg_port` copied; `last_seen` = now. `ssh_host_legacy` is not kept.
   - `pq_port`: kept if non-zero and either `wg_port + 1` (with `wg_port` ≠ 0) or
     ≥ 1024 and ≠ `wg_port`; anything else becomes `0`, and peers then reach the node's PQ
     exchange only through the relay path until its own messages show where it is
     (`cleanPQPort`, `master/coord/nodeapi.go:446-456`).
   - `ssh_port`: kept if 22, 822 or ≥ 1024; anything else becomes `0` (no managed sshd)
     (`cleanSSHPort`, `master/coord/nodeapi.go:457-465`). 822 is the managed sshd's fallback
     port (09 §5.2).
   - `client_version`: kept if empty or, after ASCII lower-casing, 1–64 bytes of `a-z`, `0-9`,
     `.`, `-`, `+`, `_`; anything else becomes `""` (`cleanVersion`,
     `master/coord/enroll.go:170-177`). `v0.5.14-16-gfded081` passes as it is.
   - `instance`: kept if empty or 1–32 bytes of `a-z`, `0-9` (no upper case);
     anything else becomes `""` (`cleanInstance`, `master/coord/enroll.go:179-186`).
   - `datapath`: kept only if `kernel` or `userspace`; anything else becomes `""`
     (`master/coord/nodeapi.go:467-474`).
   - `nat`: kept only if one of `none`, `endpoint-independent`, `symmetric`, `unknown`;
     anything else becomes `""` (`master/coord/nodeapi.go:476-483`).
   - `endpoints`: each entry is unmapped (`::ffff:a.b.c.d` → `a.b.c.d`) and kept if *usable*
     (below), not already present, and fewer than **16** kept so far; order preserved
     (`master/coord/nodeapi.go:386-391`, `master/coord/netmap.go:26`).
   - `observed`: for each entry, the address is unmapped (`::ffff:a.b.c.d` → `a.b.c.d`);
     it is dropped if `peer` is empty, equals the caller's own id, the address is not
     *usable* (below), it duplicates an earlier kept entry, or **64** are already kept.
     Unknown peer ids are kept here and filtered later (04 §6.2). The kept entries are then
     **sorted by `peer`, then `addr`** (`master/coord/nodeapi.go:392-404`).
   - `mapped`: each entry is unmapped and kept if usable, not a duplicate, and fewer than **8**
     kept.
   - *Usable* (`master/coord/nodeapi.go:414-444`): valid, port ≠ 0, and the (unmapped) IP has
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
5. Replace the node's live state (`master/coord/coord.go:520-597`). It counts as changed when
   there was none, or when any of `client_version`, `instance`, `endpoints`, `public`,
   `wg_port`, `pq_port`, `ssh_port`, `observed`, `mapped` (the list itself, because a peer's
   observation may confirm an entry) or the node's *mapped candidates* changed. The mapped
   candidates are empty unless `nat` is `endpoint-independent`; then they are the `mapped`
   entries whose IPv4 address equals `public`, or that are IPv6 and lie in the /64 of `public`
   or of one of the node's reported `endpoints` (`master/coord/coord.go:146-182`; a relay's word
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
     changes in it (`master/coord/coord.go:571-597`). The version counts each change at once;
     only the wake is delayed.
6. Long-poll (§5.4).

### 5.4 Long-poll semantics

Designed so that one node's reports, a commit, or a misbehaving node do not make the
coordinator build, sign and send a full map to every node each time
(`master/coord/nodeapi.go:218-374`, `master/coord/limits.go:78-180`, `core/api/api.go:49`):

```
slot := the node's one sync slot; an older waiting sync of the same node is ended:
        429, Retry-After: 1, {"error":"replaced by a newer sync from this node"}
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
    if ver != known or ((lost or stale) and no resend limit is pending):
        take a token from the node's "sync map" bucket (§3.1); if there is none, wait for it
            (inside the deadline) and start the loop over
        build the node's map at version ver; digest := SHA-256 of its content without
            version, issued, lease_expires and tickets (the ticket destinations count, and
            so does the public ticket key the bundles will be signed with)
        same := last exists and digest == last.digest
        if same and !lost and !stale:
            known := ver                                  # nothing new for this node: wait on
        else if same and lost and last was a resend and now − last.sentAt < ResendEvery (1 min):
            known := ver; pending resend limit until last.sentAt + 1 min
        else:
            fill in KEM keys (by hash where §5.1.3 allows), sign tickets and map,
            record it as last, reply 200 SignedNetMap
    wait for: any watched store commit | any live-state change | the resend limit ending |
              deadline | replaced | client gone
        deadline    → reply 204 No Content (empty body)
        replaced    → reply 429 as above
        client gone → return without a response
```

- **What a node is sent.** The coordinator MUST send a map when the node does not hold the one
  it was last sent (`known_version` differs from the version of the map last sent, including
  `known_version = 0`, a coordinator restart, or a node restored to older state), and when the
  map built for it now differs in content from the one it holds. It SHOULD NOT send a map that
  differs only in `version`, `issued`, `lease_expires` and ticket times. A rotated relay ticket
  key (08) makes every map new, so that nodes get bundles signed with the new key
  (`master/coord/limits.go:163`).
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
  sent (same content) is sent it once more at once, then at most once per minute.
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
  `master/coord/nodeapi.go:539-570`). The same applies to `enroll/poll` and `service-cert`
  (§8). Clients MUST NOT parse error texts (§3).

### 5.5 Map versions

- `version()` = *store state sequence* + *live-state counter*
  (`master/coord/coord.go:633-640`). The store state sequence is the sequence number of the
  last commit of the coordinator's write-ahead log that changed a *watched* table
  (`Store.Watch`, `master/store/store.go:447-458`): admin actions, enrollments, renewals,
  service certificates, touch-approved SSH certificates, …. Commits that only append to the
  audit or SSH-issuance journal — `ssh.host-cert` and `ssh.cert` without a touch — **do not**
  raise it, and neither do commits that only touch the tables
  marked unwatched: `credential` (sign counts), `session`, `reglink`, `relayusage` (relay usage
  reports), `renewal` and `restore` (13 §13.2.2). After a restart it equals the
  last such commit's sequence. The live-state counter is in memory; it starts at the coordinator's wall clock in **Unix milliseconds** when the process starts
  (`master/coord/coord.go:202-205`), so in practice versions keep growing across restarts (the
  new start value exceeds the old one by the milliseconds elapsed, which outweighs the
  live-state increments the previous process made, unless it made more than one per
  millisecond on average or the clock stepped back).
- **Expiry instants.** The live-state counter is also incremented, and every waiting
  sync, gate poll and relay sync woken, at the instant something expires by the clock alone: a
  pinhole ends, an active route reaches its review date, or an active node's keys expire
  (`master/coord/coord.go:404-438`, `core/policy/policy.go:179-205`). A replacement coordinator
  MUST send the affected nodes a new map at such an instant.
- Within one coordinator process both summands only grow, so versions are strictly
  increasing across the maps a node receives. A map's `version` is the value of `version()`
  at build time.
- The version is global, not per node; two nodes' maps of the same version are built from
  the same store state and live state.
- A client MUST treat `version` as opaque except for echoing it as `known_version`. Clients
  apply verified maps regardless of their version (no monotonicity check on `version`), but
  the upstream client refuses a map whose **`issued`** time is earlier than the `issued` of the
  map it currently applies (§5.6) (`client/daemon/sync.go:396-402`).
- **Restart behavior:** because the live-state counter starts at the clock and the long-poll
  answers any version difference, a node holding a map from before a coordinator restart
  receives the current map on its next sync (a restarted coordinator has no record of what it
  sent, so every node "lost" its map, §5.4; after the 5 s start hold). Versions may still go
  *down* if the coordinator's clock steps backwards across a restart; upstream coordinators
  answer anyway and clients accept the version. A replacement coordinator MUST answer whenever
  the node does not hold the map last sent to it and SHOULD keep versions increasing across
  restarts.
- **Idle lease.** The coordinator re-issues a node's map once the lease of the one it holds is
  half over (§5.4), at the node's next request or wake; an idle mesh therefore never fails
  closed. A client that still finds its lease expired (it could not reach the coordinator)
  fails closed and sends `known_version: 0` on its next poll (§6.3).

### 5.6 Response 200: `SignedNetMap` (`core/api/api.go:241-276`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `payload` | bytes | base64 (std, padded) | the UTF-8 JSON encoding of a `NetMap` (04 §8) |
| `sig` | bytes | base64 (std, padded) | the coordinator's sx1 signature over `payload` (untagged; at most 4772 bytes) |

**Signature** (sx1 everyday signature, specified in 06 §2.5):
`sig = Sign_sx1(coordinator_identity_key, context = "subspace netmap", message = payload)`,
where the context is the 15 ASCII bytes `subspace netmap` (no terminator) and `payload` is the
exact decoded byte string (no re-serialization) (`core/api/api.go:247-260`). In bytes:

- `m = SHA-512(lp("subspace-sx1 sig") ‖ lp("subspace netmap") ‖ lp(payload))` with
  `lp(x) = u32be(len(x)) ‖ x`;
- `sig = u16be(len(E)) ‖ E ‖ D`, where `E` is the ECDSA P-521 signature of `m` in ASN.1 DER
  and `D` the ML-DSA-87 signature (4627 bytes) of `m` with FIPS 204 context string
  `"subspace netmap"`.

The coordinator identity key is the sx1 signature key whose **tagged** public key (2727
bytes: u16be suite id `0x0001` ‖ P-521 uncompressed point (133) ‖ ML-DSA-87 public key (2592))
the node received as `coordinator_key` at enrollment and pinned (02, 01; `master/ca/ca.go:229-244`).

A client MUST (`client/daemon/sync.go:381-423`, `core/api/api.go:265-276`):

1. base64-decode `payload` and `sig`;
2. parse the pinned key as a tagged suite public key (`suite.ParsePublicKey`: the tag MUST be
   a known suite, sx1, and the rest MUST be a valid sx1 public key), and reject the map unless
   the signature verifies: `len(sig) = 2 + u16be(sig[0:2]) + 4627` exactly, the ECDSA P-521
   signature `sig[2 : 2+n]` verifies over `m` **and** the ML-DSA-87 signature `sig[2+n :]`
   verifies over `m` with context `"subspace netmap"`. Both halves MUST verify;
3. JSON-decode `payload` (unknown fields ignored);
4. reject the map unless `self.node_id` equals its own node id
   (`client/daemon/sync.go:392-395`);
5. reject the map if its `issued` is earlier than the `issued` of the map it currently applies
   (`client/daemon/sync.go:399-402`, `newerMap` at `client/daemon/sync.go:425-441`), so a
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
| 200 | `SignedNetMap` | the node does not hold the map last sent to it, its content changed, or its lease is half over (§5.4); immediately or when that happens before the deadline |
| 204 | none | 55 s passed with nothing new for this node |
| 400 | error | body not valid JSON for `SyncRequest` (including empty or >1 MiB), or not received within 15 s |
| 401 | error | §2.3: no certificate, or one that is not on record for the node |
| 403 | error | caller is a relay-tranche node |
| 409 | error | renew-only certificate (§2.3 step 3) or caller not strict (owner or tranche changed) |
| 421 | error | `-node-api-mesh-only` and the request did not use the mesh SNI (§2.1) |
| 428 | error | `report_hash` names no report the coordinator holds (§5.1.2) |
| 429 | error, `Retry-After` | per-node sync rate limit (§3.1), or `replaced by a newer sync from this node` (§5.4) |
| 500 | error | map build or signing failed |
| (TLS failure) | — | presented certificate fails handshake verification (§2.2) |

A non-active (quarantined, disabled, owner-suspended or key-expired) node is **not**
refused: it gets 200 with a map whose `quarantined` is `true` and which has no peers,
relays or tickets (04 §7.3). Its sync still updates its live state (without waking anyone,
§5.3 step 5).

---

## 6. Client sync loop (normative for interop where marked)

Source: `client/daemon/sync.go:24-73,212-379`.

### 6.1 Loop

```
backoff := 0; reject := 0; need_kem := false; wait := 0; hold := false
while the tunnel is up:
    sleep `wait` if one was set below. A resync request (§6.5) ends the sleep at once,
        unless hold is set (the wait follows a failure): then only a change of network
        (a kick, §6.5) ends it early, and only if kickEnds is set
    wait := 0; hold := false
    wait for a renewal that is under way (§7.1), then take the current control client
    known := current map's version, or 0 if none
    POST /api/v1/node/sync — full report, or its hash (§5.1.2); cancellable, see §6.5
    cancelled for a resync → loop at once (no 1 s gap)
    200 → verify (5.6 steps 1–4) and check order (5.6 step 5);
          on verify failure or older map: record error, FAIL(answered)
          keys missing (5.6 step 6): need_kem := true (if it already was: record error,
              FAIL(answered))
          otherwise need_kem := false; backoff := 0; reject := 0;
              apply (04 §12), persist the SignedNetMap and the kept KEM keys
    204 → clear the recorded sync error; reject := 0;
          if the answer came in under 5 s (the coordinator did not hold the poll):
              FAIL(answered)
          else backoff := 0
    409 → POST /api/v1/node/renew (§7); on failure FAIL(the renewal's error), record it
    401 → fail closed (§6.3: the closed form of the held map, at once); make a new control
          client from the certificate in the state file;
          if that certificate is another one than the one refused (a renewal finished while
              the sync was on its way): sync again at once, once;
          else reject := jittered(reject, 30 s, 15 min);
               wait := max(reject, Retry-After of the 401); hold := true; kickEnds := true;
               record "the coordinator refuses this node's certificate (...) ..."
    anything else (network error, TLS failure, 400, 403, 421, 428 twice, 429, 500,
          answer over 64 MiB) → FAIL(err), record "sync: <error>"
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

(`jittered`: "decorrelated jitter", `client/daemon/sync.go:68-79`; `Retry-After` as read in
§3.1, at most 2 hours; `FAIL` is `failed`, `client/daemon/sync.go:234-245`; the wait and its
`hold` at `client/daemon/sync.go:246-272`.)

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
- A client MUST NOT start syncs less than 1 s apart, whatever the answers (`syncGap`), and
  SHOULD treat a 204 that arrives within 5 s as a failure for backoff purposes (a coordinator
  or middlebox that answers 204 at once otherwise makes the loop spin).
- After a 200 or a held 204 the next poll starts immediately (subject to the 1 s gap).
- The upstream client logs the same sync error at most once per 5 minutes (the repeats are
  counted and logged with the next line) and logs each wait as `again_in`
  (`client/daemon/sync.go:156-184`). Informative.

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
  full report at once (`client/control/control.go:368-384`).
- A 429 `replaced by a newer sync` can only reach a client that had two syncs open; the
  upstream client cancels its outstanding request before it sends the next.

### 6.2 Persistence and restart

- After applying a verified map the client persists the `SignedNetMap` as received (not the
  decoded map; it may name KEM keys by hash) and, beside it, the KEM keys it keeps
  (`client/daemon/sync.go:409-418`; layout in 12).
- When the tunnel comes up, the client re-verifies the persisted map against the pinned
  key, completes its KEM keys from the stored ones, and applies it immediately, before
  contacting the coordinator; its version becomes the first `known_version` and its `issued`
  the floor for §5.6 step 5 (`client/daemon/daemon.go:583-614`, `client/daemon/wiring.go:231-232`).
  (This path does not re-check `self.node_id`.) A stored map whose lease has expired, or one
  that names a key by hash that is not stored with it, is applied in its **closed form**
  (§6.3) instead of being ignored: the node has its address,
  mesh ranges and DNS setup but no peers, and its first sync names version 0, which the
  coordinator answers with every key.

### 6.3 Lease enforcement (fail closed)

- `lease_expires` = `issued` + `NetMapLeaseValid` (24 h) (`core/api/api.go:50`,
  `master/coord/netmap.go:139`).
- A client MUST NOT configure peers, relays or tickets from a map whose `lease_expires` is
  not in the future at apply time, and MUST remove all peers once the lease of the applied
  map passes (`client/daemon/apply.go:195-225,241-248`).
- **Both clocks.** The upstream client ends a lease when the wall clock reaches
  `lease_expires` **or** when as much time as the lease had left when the map arrived has
  elapsed since then (the larger of what the monotonic and the wall clock say,
  `core/wireguard/noise.go:54-64`), whichever is first: a wall clock set back does not keep a
  lapsed lease (and with it peers the coordinator may have revoked) alive. A client SHOULD do
  the same.
- The upstream client acts at the instant the lease ends (a timer; and at once after a wake
  from sleep or a network change)
  (`client/daemon/maintain.go:47-79,135-139`, `client/daemon/netwatch.go:170-173`). It then
  applies the **closed form** of the held map (`closedMap`, `client/daemon/daemon.go:768-780`):
  `{self, lease_expires, mesh_domain, search_domains, dns_upstreams, mesh_ranges}` of the old
  map and nothing else (version 0, zero `issued`, no peers, no inbound rules, no records, no
  relays, no tickets). Consequences that are part of the observable contract:
  - the next poll sends `known_version: 0`, so any reachable coordinator answers with a
    fresh map immediately (after the currently outstanding poll returns, ≤ 55 s);
  - the inbound filter becomes empty (nothing new admitted);
  - mesh addresses stay routed to the tunnel (`mesh_ranges`), where they are dropped, and mesh
    names stop resolving instead of answering from the last map or falling through to the
    system's resolvers; nothing leaves in clear by another route (04 §11 and §12.6);
  - an exit node in use is no longer used (the closed form has no peers): internet traffic
    goes out directly again (04 §12.7), and a node that is an exit stops forwarding (the
    closed form has no `exit_clients`).

  The same holds for the 401 path, which applies the closed form with `lease_expires` = now.

### 6.4 Timeouts (upstream client)

| Call | Timeout | Source |
|---|---|---|
| any JSON request: total (`http.Client.Timeout`) | 75 s (`DefaultLongPoll` + 20 s) | `client/control/control.go:140` |
| response headers (`ResponseHeaderTimeout`) | 70 s (`DefaultLongPoll` + 15 s) | `client/control/control.go:138` |
| TCP connect / TLS handshake | 30 s / 15 s | `client/control/control.go:134-137` |
| idle keep-alive connection | 90 s | `client/control/control.go:136` |
| TCP keep-alive | after 60 s idle, every 60 s, 3 probes | `client/control/control.go:40,134-135` |
| HTTP/2 health check | a ping when nothing arrived for 60 s; connection closed without an answer in 10 s | `client/control/control.go:48-49,139` |
| `enroll/start` | 15 s | `client/daemon/daemon.go:1222` |
| `enroll/poll` | until `expires_at` of the enrollment, every `interval` s (min 1); a poll with no answer, a 429 or a 5xx is retried after a wait doubling to 30 s, or `Retry-After` (§3.1) | `client/daemon/daemon.go:1303-1304`, `client/control/control.go:269-314` |
| `service-cert`, `ssh-cert`, `ssh-host-cert` | 20 s | `client/daemon/daemon.go:1663,1714,1729` |
| `gate` | 20 s for a plain fetch; 75 s for a long-poll | `client/daemon/gate.go:18-22` |
| `renew` | 45 s | `client/daemon/sync.go:46,473` |
| `sync` | no extra deadline (75 s total) | — |
| `release` | 5 min context, capped by the 75 s client timeout | `client/daemon/update.go:77` |
| release file download | the caller's context (5 min from the daemon), **not** the 75 s timeout; 30 min if the context has no deadline | `client/control/control.go:61-63,536-561` |

A coordinator MUST answer a sync within 70 s of receiving the request headers (55 s
long-poll plus build time). The relay's coordinator client uses the same 75 s / 70 s / 90 s
timeouts and a 30 s connect timeout (`relay/coordclient/coordclient.go:106-115`).

### 6.5 Early re-poll

The client cancels the outstanding sync request and immediately sends a new one (a "resync",
`client/daemon/sync.go:255-265,277-290,303`) when:

- the local managed-sshd port changes (`client/daemon/daemon.go:1041-1045`);
- the machine woke from sleep or its addresses changed (a *kick*): the daemon's sockets are
  first pinned again to the interface that now has the default route if an exit node is in
  use, then the control client is replaced, so the new sync goes over a new connection and
  carries a full report (`client/daemon/netwatch.go:152-167`);
- the exit node is turned on or off (04 §12.7): the same kick, because connections made before
  now take the other path (`client/daemon/exit.go:104-106`);
- a certificate renewal starts: the sync under way is ended and the next one waits for the
  renewal to finish (`client/daemon/sync.go:455-472`).

A resync request that comes while the loop waits after a failure does **not** end the wait
(§6.1); the sync after the wait reports what changed.

The coordinator sees a closed connection (or a newer sync from the same node, §5.4) and must
simply drop the waiting request.

---

## 7. `POST /api/v1/node/renew`

Issues a fresh node identity certificate for the **same identity key** (the public key of
the presented leaf), with the node's *current* owner, tranche and FQDN.

Request: any body; the coordinator does not read it. The upstream client sends `{}`
(`api.RenewRequest`, `core/api/api.go:595`).

Processing (`master/coord/renew.go:326-462`; see §2.3):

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
   a commit (`master/coord/renew.go:300-324,348-356`). A coordinator MUST NOT issue a second,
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
      (`master/coord/renew.go:403-411`, `core/model/model.go:478-491`). After a rename, those
      certificates name an FQDN that another node may later take. (The admin command that
      transfers, demotes or renames already does this at the time of the change; this covers
      any other path.)
   8. if 12 (`maxNodeCerts`) unexpired node certificates are on record → **403**
      `{"error":"the node already holds 12 unexpired node certificates"}`;
   9. issue a node certificate: subject from `(node id, owner id, tranche id)` and the
      current FQDN `<node>.<tranche>.<mesh_domain>`; key = the presented leaf's public key;
      issued by the tranche's current intermediate; validity `now − 5 min` to
      `min(now + 7 days, intermediate NotAfter)` (`master/ca/ca.go:69-70,490-507`; profile in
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
       the map version (§5.5); nodes whose map content is unchanged are not sent a new map for
       it (§5.4).

**The presented certificate stays usable.** It keeps authenticating every call until the new
certificate is first used and one minute longer, or until it expires (§2.3 step 5). So a
renewal whose answer is lost, or a request sent with the old certificate just as the new one
is issued, does not lock the node out.

A plain renewal (strict, same name) does **not** put the superseded certificate into
`revoked_certs`: it stays valid for peers, relays and the gate (midway) until it expires. This is
deliberate: it has the same key, identity and name as the new one, so revoking it would protect
nothing and would make relays drop the node's registrations on every renewal.

Response 200 `CertResponse` (`core/api/api.go:575-579`):

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `cert_chain` | [][]byte | array of base64 DER | `[leaf, intermediate]` |
| `not_after` | time | RFC 3339 | the leaf's NotAfter |

All errors in step 4 are 403 (not 404/500).

### 7.1 Client renewal timing (`client/daemon/maintain.go:14-172`, `client/daemon/sync.go:443-531`)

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
  leaf's DNS SANs (the node was renamed) (`client/daemon/maintain.go:162-167`). If the renewed
  certificate still does not carry that name, the upstream client records `the renewed
  certificate doesn't name this node as the network map does` and applies the retry backoff
  instead of renewing in a loop.
- A client MUST renew on a 409 from **any** node call and then repeat the call (§2.3). The
  upstream client does so for `sync` (§6.1) and for `service-cert`, `ssh-cert`,
  `ssh-host-cert`, `gate` and `release` (`client/daemon/sync.go:533-561`); it repeats the call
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
  (`relay/coordclient/coordclient.go:45-57`).
- All upstream clients and relays use the same 3-day threshold, so the "not due" 429 does not
  affect them in normal operation. A client that renews earlier (e.g. on every start) gets 429
  until 3.5 days before expiry and must keep using its current certificate.

### 7.2 Status summary

| Status | When |
|---|---|
| 200 | renewed, or the earlier answer again (§7 step 2) |
| 401 | §2.3: no certificate, or one that is not on record for the node (deleted node; a certificate unknown to the record and not adoptable; one expired more than 30 days ago fails the handshake instead) |
| 403 | node missing, not active, certificate no longer acceptable by the time of the commit, 12 node certificates on record, or issuance failed |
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
`master/coord/netmap.go:504-511`) is not active: it receives quarantined maps and 403 on renewal
until an admin re-authorizes it (`master node reauthorize`; 13). The upstream client warns from
30 days before that date (12).

---

## 8. `POST /api/v1/node/service-cert`

Issues a TLS server certificate for `<name>.<node fqdn>` to the calling node only.

Request `ServiceCertRequest` (`core/api/api.go:569-573`):

| JSON | Type | Encoding | Required | Meaning |
|---|---|---|---|---|
| `name` | string | — | yes | one DNS label: 1–63 chars of `a-z`, `0-9`, inner `-`; not reserved (`core/validate/validate.go:48-63`) |
| `public_key` | bytes | base64 of PKIX (SubjectPublicKeyInfo) DER | yes | the service's public key (the upstream client generates ECDSA P-256) |

Processing (`master/coord/nodeapi.go:485-537`): 409 for a renew-only certificate (§2.3); 429
from the per-node rate limit (§3.1: burst 10, one per 5 min); 409 if not strict
(`node identity changed; renew first`); 400 `malformed request`; 400 with the label error for a bad `name`; 400 `bad public key` if the DER
does not parse; then, in one store transaction (audit action `node.service-cert`, actor
`{user: owner id, host: "node:<node id>"}`): 403 `node is not active`; 403
`relays get no service certificates`; expired entries are dropped from the node's
`node_certs`, `service_certs` and `revoked_certs`; 403 `the node already holds 64 unexpired service
certificates` if 64 (`maxServiceCerts`) remain; on an issuance or store failure, 403 with the
generic `the coordinator could not complete this request; try again later`.
The certificate is issued by the node's tranche intermediate for DNS name
`<name>.<node>.<tranche>.<mesh_domain>`, EKU `serverAuth` only, validity `now − 5 min` to
`min(now + 7 days, intermediate NotAfter)` (`master/ca/ca.go:545-559`).

Issuance is recorded: `{serial, not_after}` is appended to the node's `service_certs`
(13 §13.2.8) and committed. Consequences: the commit raises the map version (every long-poll
wakes, §5.5, but no node is sent a map for it unless its content changed, §5.4); while the node
is not active, or after a transfer, demotion or rename, the serial is listed in
`revoked_serials` (maps, gate configs, relay syncs) until it expires, and the gate (midway)
refuses an upstream presenting it (11).

Response 200: `CertResponse` (§7). The upstream client checks that the chain is non-empty, that
the leaf parses, has a DNS SAN and carries the key it generated (else `coordinator returned a
certificate for another name or key`) (`client/daemon/daemon.go:1651-1689`). No renewal is
performed by the daemon; callers re-run `subspace cert` (12).

---

## 9. Compatibility

**No compatibility with v0.5.x.** A v0.6.0-next coordinator and v0.5.x clients, relays or
gates cannot work together in either direction; the network was replaced, not upgraded, and
every node enrolls anew. Concretely:

- **TLS name.** Enrolled clients send SNI `master.<mesh_domain>` and expect a mesh certificate
  for that name; v0.5.x clients send `hyperspace.<mesh_domain>` (answered with the public
  certificate, which does not chain to their pinned root) and v0.5.x coordinators have no
  `master.<mesh_domain>` certificate: every handshake fails.
- **Pinned coordinator key.** `coordinator_key` is a 2727-byte tagged sx1 public key (was a
  32-byte Ed25519 key), and maps are signed with sx1 under context `"subspace netmap"` (was
  Ed25519 over `"subspace-netmap-v1\x00" ‖ payload`): neither side verifies the other's maps.
  The enrollment fingerprint is computed over the new key (02).
- **Static KEM key.** `mlkem_static_pubkey` is a 1701-byte sx1 keyx key (was a 1184-byte
  ML-KEM-768 key); the coordinator refuses an enrollment with any other size or an invalid key
  (`bad static KEM public key`, 02), and the key exchange uses new message types (06).
- **Client state.** A client state file from v0.5.x (no `kem_key`) is reset on load: fresh
  keys, `server` cleared, the node must enroll again (12).

**What is still negotiated.** Within v0.6.0-next the following gates are live code and a
client MUST handle both outcomes:

- The coordinator never requires any `SyncRequest` field: absent ports are 0, absent lists
  empty, absent `ssh_host_legacy` false, absent `caps` none. A peer that has not synced since
  the coordinator process started has no live state; it still appears in maps but without
  `endpoints`, with `pq_port` 0 and no `client_version` (04 §7.4).
- Sync capabilities `kem-hash` and `report-hash` (§5.1.1) and `need_kem` (§5.1.3): a client
  that lists neither gets every key in full and always sends its full report; a coordinator
  that lists neither in `Subspace-Sync-Caps` gets full reports.
- Peer wire forms (`Peer.caps`, 04 §5.5) and the reply-only trimming (04 §5.2) are decided by
  `-withhold-from-old-clients` and, without it, by whether both nodes send a session token and
  the peer reports a **release** version `vX.Y.Z` ≥ `v0.5.8` (`versionSince`,
  `master/coord/netmap.go:379-386`). Builds from `next` report `vX.Y.Z-N-g<commit>`
  (e.g. `v0.5.14-16-gfded081`), which is not a release and never passes that test; the live
  deployment therefore runs `master serve -withhold-from-old-clients`
  (`deploy/next/install-master.sh:53`), so every peer in every map is bare when reply-only and
  carries both caps. A client MUST NOT rely on its reported version for these forms.
- A coordinator stores `client_version`, `datapath` and `instance` only when well-formed
  (§5.3); odd values from third-party clients become `""` (peers then treat the version as
  unknown, 06). It also drops a `pq_port` that is neither `wg_port + 1` nor ≥ 1024 (and ≠
  `wg_port`), and an `ssh_port` other than 22, 822 or ≥ 1024: a third-party client SHOULD put
  its key-exchange port at `wg_port + 1` and run any managed sshd on 22 or an unprivileged port
  (822 only as a fallback), or peers won't be told of them.
- Map fields a client may not know: unknown fields are ignored (§1). New map fields of
  v0.6.0-next (`self.exit`, `peers[].exit`, `exit_clients`) are in 04 §8; relay-sync and
  gate-config fields in 08 and 11.
- **Clients and the connection pools.** Every upstream client presents its node certificate
  on every pinned connection and so lands in the node pool while its certificate is current. A
  client that sends node API calls without a certificate on some connections (none should:
  they would fail `nodeAuth`), keeps more than 8 connections, presents a renew-only
  certificate, or makes anonymous calls on long-lived connections, sees those connections
  closed after 15 s idle or at the latest after 5 min, and MUST reconnect.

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

## 11. Docs vs code

- `docs/spec.md` at `fded081` still describes the v0.5.14 system under its old names
  (`hyperspace`, `zeropoint`, `hyperspace.<mesh_domain>`, Ed25519-signed maps, ML-KEM-768
  static keys, the `pqpsk` exchange); `docs/deploy-next.md` describes the new deployment. This
  chapter follows the code at `fded081`.
- docs/spec.md §3 "Lifecycle" says suspending a user denylists their node and service
  certificates. The code does this through `revoked_serials` (every unexpired node and service
  certificate of every inactive node, plus certificates retired by transfer, demotion or
  rename): the gate refuses such upstream certificates, relays refuse such registrations, and
  nodes refuse relays presenting them. Deleted nodes are covered too.
- docs/spec.md §3 says clients that miss an update fail closed once their lease expires; they
  do, and the coordinator refreshes leases at half time (§5.5).
- docs/spec.md §5 describes the mesh TLS name and `-node-api-mesh-only` as implemented (§2.1),
  under the old name `hyperspace.<mesh_domain>`. It says the mesh certificate is "renewed
  automatically"; the code re-issues it when a third of its 30-day lifetime is left, and on
  every restart.
- docs/spec.md §10 matches the code for node certificates, sync capabilities, pacing and the
  client loop as specified here. Two details it does not state: the report digest is computed
  over Go's re-encoding of the parsed request (§5.1.2), and a certificate retired by rename,
  transfer or demotion gets 409 (not 401) on every call but `renew` even when it is the current
  one (§2.3). It says "for 5 s after a start, nodes that hold a map are not sent one"; in the
  code the hold applies to requests with a non-zero `known_version`, whatever the node actually
  holds (§5.4).
- docs/spec.md ("Listeners") describes the three connection pools, the node reserve and the
  accept rate as implemented (§2.1).
- docs/spec.md §10 says leases end "when the time it had left on arrival has passed on the
  monotonic clock"; the code uses the larger of the monotonic and the wall-clock difference
  (§6.3), which also counts time asleep.
- docs/spec.md ("Sync never ends") describes the jittered backoff, `Retry-After` and the
  failure wait that a resync does not cut short as implemented (§6.1).
