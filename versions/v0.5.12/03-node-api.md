<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 03 — Node API (`/api/v1/...`)

Release: **v0.5.12** (snapshot commit c0f35a3). Copyright (c) 2026, Mirae Research.

This document specifies every HTTP endpoint a node (client daemon `subspace`, the relay
binary, or a zeropoint host's daemon) calls on the coordinator (`hyperspace`). It fixes
the transport (including the coordinator's mesh TLS identity), the authentication rules,
the per-node rate limits, each request and response body, every status code, the long-poll
semantics of `node/sync`, map versions and leases, and the client's retry, backoff and
timeout behaviour.

The *contents* of a network map (how the coordinator computes it and how a client applies
it) are in [04-netmap-and-policy.md](04-netmap-and-policy.md). Enrollment is in
[02-enrollment-and-web.md](02-enrollment-and-web.md); relay sync in
[08-relay-coordinator.md](08-relay-coordinator.md); SSH in [09-ssh.md](09-ssh.md);
releases in [10-release-and-update.md](10-release-and-update.md); gate configuration in
[11-zeropoint.md](11-zeropoint.md). Certificate profiles are in [01-pki.md](01-pki.md).

All source citations are relative to the snapshot root.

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
  (plain `json.Unmarshal`, no `DisallowUnknownFields`) (`server/coord/nodeapi.go:67-73`,
  `client/control/control.go:196`). Implementations MUST ignore unknown fields so that
  later releases can add fields. Optional protocol features added in v0.5.8 are negotiated
  by capability names (§5.1.1); unknown capability names MUST be ignored too.
- Identifiers: node, user and tranche ids are 26-character lowercase RFC 4648 base32
  strings without padding (16 random bytes) (`server/db/db.go:276-282`). Clients MUST
  treat them as opaque strings.
- Placeholder names: `control_host`, `mesh_domain`, `gate_domain`, `relay_domain` as in
  [00-overview.md](00-overview.md).

---

## 2. Transport

### 2.1 TLS and the coordinator's mesh TLS identity

The node API is served on the same HTTPS listener as the web UI, at `https://control_host/`
(default port 443), under **two server certificates chosen by TLS SNI**
(`server/cmd/hyperspace/main.go:352-430`, `server/coord/meshtls.go`, `core/api/coordtls.go`):

| SNI | Certificate | Used by |
|---|---|---|
| `hyperspace.<mesh_domain>` (case-insensitive; `api.CoordinatorServerName`) | the **mesh TLS certificate**, issued by the mesh root | enrolled nodes and relays (v0.3.0 and later) |
| anything else (normally `control_host`) | the publicly trusted certificate for `control_host` (ACME or operator-supplied; 01-pki.md) | browsers, enrollment (02 §3.1), v0.2.x nodes and relays |

Coordinator requirements:

- The coordinator MUST offer TLS 1.3 and ALPN `h2` and `http/1.1`. **Changed in v0.5.8:** the
  v0.5.12 coordinator accepts **TLS 1.3 only** (`MinVersion` TLS 1.3; until v0.5.7 it accepted
  1.2) (`server/cmd/hyperspace/listen.go:54-56`, `server/cmd/hyperspace/main.go:377`). Every
  upstream client and relay negotiates 1.3; a third-party client that only speaks TLS 1.2 can no
  longer connect.
- It MUST answer a ClientHello whose SNI is `hyperspace.<mesh_domain>` with a certificate that
  chains to the mesh root and has DNS SAN `hyperspace.<mesh_domain>` and EKU `serverAuth`. v0.5.12
  issues it directly from the root (chain sent: `[leaf]` only; the root is the client's anchor):
  ECDSA P-256 key generated in memory and never stored, subject `CN=<name>, O=subspace`,
  KeyUsage digitalSignature, validity `now − 5 min` to `min(now + 30 days, root NotAfter)`
  (`server/ca/ca.go:473-507`). It is issued before the listener opens (`hyperspace serve`
  refuses to start if that fails) and re-issued by the hourly maintenance job when 10 days
  (a third of its lifetime) or less remain (`server/coord/meshtls.go:33-54`); a restart
  always issues a new one (13 §13.8).
- The mesh name is `"hyperspace." + mesh_domain` (any trailing dot of `mesh_domain` removed).
  `hyperspace` is a reserved label, so no node, tranche or service can take that name.
- Both names reach the same handlers; client-certificate rules (§2.2) are identical.
- **`hyperspace serve -node-api-mesh-only`** (default off): every request whose path starts with
  `/api/v1/node/` or equals `/api/v1/relay/sync` and that did not arrive with the mesh SNI is
  answered **421 Misdirected Request**, `Content-Type: application/json`, body
  `{"error":"the node API is served only under the mesh certificate (hyperspace.<mesh_domain>); update this client"}`,
  before any other processing (`server/coord/meshtls.go:87-109`). Enrollment and
  `GET /api/v1/root.pem` are never restricted. The flag is meant to be turned on once every node
  and relay runs v0.3.0 or later.
- **Connection limits (new in v0.5.8; pools changed in v0.5.11)**
  (`server/cmd/hyperspace/listen.go:58-124`, `server/ratelimit/conn.go:14-43,64-79,149-160,218-248,282-330`,
  flags at `server/cmd/hyperspace/main.go:264-267`). The HTTPS listener (and the port-80
  listener) keeps three pools of TCP connections. Every connection starts **pending** (accepted,
  first request still to come); at its first request it is classified once: a connection whose
  TLS handshake ended with **a client certificate** goes to the **node pool**, every other one
  (browsers, clients that enroll, anyone) is **anonymous**. Classification looks only at whether
  a certificate was presented; a presented certificate that does not verify has already failed
  the handshake (§2.2), and the call itself is judged by `nodeAuth` (§2.3) as before.

  | Pool | Total (flag, default) | Per client address (flag, default) | Expiry |
  |---|---|---|---|
  | node | `-max-conns` **1024** | `-max-conns-per-client` **64** | none but the server's `IdleTimeout` (2 min); never displaced |
  | anonymous | `-max-anon-conns` **1024** | `-max-anon-conns-per-client` **8** | closed after **15 s** without a request, at its **first idle moment after 60 s**, and after **5 min** whatever it is doing |
  | pending | a quarter of the anonymous total, at least 16 (256 by default) | as anonymous, counted apart | closed when no first request came within 15 s |

  "Per client address" counts an IPv4 address or an IPv6 /64; an IPv6 /56 gets twice as many, an
  IPv6 /48 or an IPv4 /24 four times (anonymous by default: 8 per address, 32 per /24). A full
  anonymous or pending pool **makes room** instead of refusing: in the anonymous pool the
  newcomer replaces the longest-idle connection (if none is idle, the oldest active one past
  60 s of age), in the pending pool the oldest pending connection; when it is a client's own
  limit that is reached, only that client's connections are candidates
  (`server/ratelimit/conn.go:218-248`). A connection
  with a certificate that does not fit the node pool is served as an anonymous one. A connection
  is refused (closed as soon as it is accepted, before the TLS handshake, or at classification)
  only when no room can be made. One HTTP/2 connection carries at most **32** concurrent streams
  (`MaxConcurrentStreams`), request headers are limited to 64 KiB, and the listener uses a 60 s
  TCP keep-alive. Until v0.5.10 there was a single pool (1024 in total, 64 per client address,
  no expiry) that refused newcomers.

  A client MUST treat a connection that is closed on arrival, or closed between requests, like
  any other network error, and MUST retry on a new connection (§6.1). A node SHOULD present its
  client certificate in the handshake on every connection (as every upstream node does) and use
  one connection for all its calls (HTTP/2): every node behind one public address needs a slot of
  that address's 64. Anonymous calls (enrollment, `root.pem`) MUST NOT rely on a connection
  staying open for more than 15 s idle or 5 min in all; an enrollment poll (02) is a short
  request on a fresh or reused connection.

Client requirements:

- **Enrolled** (all endpoints except enrollment and `root.pem`): a node or relay MUST dial
  `control_host` (the `server` URL it enrolled with), send SNI `hyperspace.<mesh_domain>`, and
  verify the server certificate **only** against the mesh root it pinned at enrollment (02 §4.3)
  — never against the system roots or the `--ca` file. `mesh_domain` is taken from the pinned
  root's single permitted DNS name constraint; a root without exactly one fails with
  `api: pinned root is not a subspace root CA (no single permitted mesh domain)`
  (`core/api/coordtls.go:37-67`, `client/control/control.go:114-125`,
  `relay/coordclient/coordclient.go:84-95`). `ForceAttemptHTTP2: true`
  (`client/control/control.go:134`). **Changed in v0.5.8:** the pinned configuration has TLS
  MinVersion **1.3** (was 1.2), so that the node certificate (which names the node, its owner and
  its tranche) is never sent in clear (`core/api/coordtls.go:63-66`). A client SHOULD refuse to
  present its node certificate over TLS 1.2; consequently a v0.5.8 or later client or relay
  cannot use a coordinator that offers only TLS 1.2 (no upstream coordinator does).
- **Enrollment** and `root.pem`: as 02 §3.1 (system roots plus optional `--ca`, SNI
  `control_host`; `client/control/control.go:95-112`; the client's first-contact configuration
  also has MinVersion TLS 1.3 since v0.5.8, the relay's still 1.2,
  `relay/coordclient/coordclient.go:65-66`).
- **Map authenticity does not rest on TLS.** Every network map is signed with the coordinator's
  Ed25519 identity key that the node pinned at enrollment (§5.6). The control host's name may
  change without re-enrollment as long as the old URL still reaches the coordinator; its public
  TLS certificate does not matter to enrolled nodes (v0.3.0 and later).

**Interop note (mixed versions):**

- v0.2.x nodes and relays send SNI `control_host` and verify the public certificate, so a
  v0.5.12 coordinator serves them unchanged — unless `-node-api-mesh-only` is set, in which case
  every sync, renewal, certificate, gate, release and relay call of theirs gets 421 (the
  v0.2.x client treats it as an ordinary error and backs off forever; §6.1).
- A v0.5.12 node or relay **cannot use a v0.2.x coordinator's node API**: that coordinator has no
  mesh certificate and answers the mesh SNI with its public certificate, which does not chain to
  the pinned mesh root, so every handshake fails. Upgrade the coordinator before any client or
  relay.

### 2.2 Client certificates (mTLS)

- The coordinator's TLS config MUST request, and not require, a client certificate, naming the
  **mesh root CA** as the only acceptable issuer: the server sends a CertificateRequest listing
  the root's subject, accepts connections without a client certificate (browsers, enrollment),
  and **verifies any certificate that is presented** during the handshake. v0.5.12 does this
  with `ClientAuth = RequestClientCert` and its own `VerifyPeerCertificate`, which applies the
  chain check of §2.3 step 2, **including the renewal grace for an expired leaf**
  (`server/coord/renew.go:65-107`). (Until v0.5.7: Go's "verify if given", which refused every
  expired certificate in the handshake.)
- A node MUST present its node identity certificate chain `[leaf, tranche intermediate]`
  (exactly the `cert_chain` it received from enrollment or renewal) with its ECDSA P-256
  identity key (`client/daemon/sync.go:76-96`). The intermediate MUST be sent; the
  server only holds the root. The same client certificate is presented under either SNI
  (§2.1).
- **Interop note:** because verification happens in the TLS handshake, a presented
  certificate that is not yet valid, not chained to the root, lacks the `clientAuth` EKU, or
  expired more than **30 days** ago makes the **handshake fail** (TLS alert, no HTTP response)
  rather than produce a 401. **Changed in v0.5.8:** a certificate that expired at most 30 days
  ago (`model.RenewGrace`, `core/model/model.go:399-402`) and verified a second before its own
  `NotAfter` passes the handshake; whether it is then good for anything is decided per request
  (§2.3). A v0.5.7 or earlier coordinator fails the handshake for every expired leaf, and a node
  whose leaf expired there must re-enroll (§7.3).
- Enrollment endpoints and `GET /api/v1/root.pem` are called *without* a client
  certificate (the v0.5.12 client uses a separate, unpinned `control.Client` with no certificate
  for enrollment, `client/daemon/daemon.go:1021`).

### 2.3 Node authentication (`nodeAuth`)

Every endpoint marked "node" in §4 runs this check before its handler
(`server/coord/renew.go:184-236`). **Rewritten in v0.5.8** (until v0.5.7 exactly one certificate
per node was accepted, the one issued last, on every call including renewal; four ordinary
events then locked a node out for good: a renewal whose answer was lost, a week switched off, a
coordinator restored from a backup, and a request sent with the old certificate just as the new
one was issued). The coordinator MUST implement:

1. If the request carries no peer certificate → **401** `{"error":"node certificate required"}`.
2. Verify `PeerCertificates[0]` against the root pool with `PeerCertificates[1:]` as
   intermediates, at the coordinator's current time, requiring EKU `clientAuth`; then parse
   the node identity from the subject (Organization exactly `["subspace node"]`,
   `serialNumber` = node id, OU `owner=<user id>`, OU `tranche=<tranche id>`; all three
   non-empty) (`server/ca/ca.go:553-567`, `core/api/api.go:606-622`). If that fails and the
   leaf's `NotAfter` is in the past by at most 30 days (`RenewGrace`), verify again as of
   `NotAfter − 1 s` (the intermediate may have ended too by now); if that succeeds the
   certificate counts as **expired** (`server/coord/renew.go:91-107`). Any other failure →
   **401** `{"error":"node certificate not valid"}` (in practice the handshake has already
   failed, §2.2).
3. Look the node up by the subject's node id and judge the certificate's **standing** against
   the node's record (`server/coord/renew.go:129-156`; the record's fields are in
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
   | not on record, but *adoptable*: the store was restored from a backup at most 7 days ago, the leaf's `NotAfter` is later than the recorded `node_cert_not_after`, its `owner=` and `tranche=` equal the node's, and its single DNS SAN is the node's current FQDN (`server/coord/renew.go:163-182`) | **renew-only** (the renewal adopts it, §7 step 4) |
   | anything else, or no such node | **refused** |

   - refused → **401** `{"error":"node certificate revoked or node deleted"}`;
   - renew-only on any endpoint but `POST /api/v1/node/renew` → **409**
     `{"error":"this node certificate is expired or superseded; renew the node certificate"}`;
   - renew-only on `renew`, and current on every endpoint → authenticated.

   (The coordinator does not consult `revoked_serials` (01 §7) as such: the standing above
   covers it.)
4. Compute **strict** := the stored node's `owner_user_id` equals the certificate's `owner=`
   **and** its `tranche_id` equals the certificate's `tranche=`. Strict is false after an admin
   transfers the node to another owner or demotes it to another tranche. (Since v0.5.8 the admin
   command retires the node's certificates when it makes such a change, and when it renames the
   node (13 §13.6.4), so the node's certificate is renew-only from that moment and every call but
   `renew` gets the 409 of step 3 before any strictness check.)
5. **First use of a renewed certificate.** When the caller is authenticated with
   `node_cert_serial`, a `prev_cert_serial` is on record and `prev_cert_until` is more than
   1 minute (`renewOverlap`) away, the coordinator sets `prev_cert_until = now + 1 min` in a
   commit of its own (audit action `node.renew.used`, actor as in §7 step 4) before running the
   handler (`server/coord/renew.go:216-233,249-268`). So the certificate a renewal was asked
   with keeps authenticating **every** call until the new one is first used and one minute
   longer (for requests already on their way), or until it expires, whichever is first.

What the rules mean for a client (normative for clients):

- **401 is final for that certificate**: the node was deleted, or the certificate is not on
  record for it. A client MUST fail closed (§6.1).
- **409 on any call means "renew, then repeat the call"** (the certificate is good for renewing
  only: expired, superseded by one already in use, or retired because the node's owner, tranche
  or name changed). A client MUST answer a 409 from any node endpoint by calling `renew` (§7),
  as clients since v0.2 do for `sync`; the v0.5.12 client does it for every call
  (`client/daemon/sync.go:464-492`).
- A renewal may be repeated with the same certificate; it returns the same new certificate
  (§7 step 2).

`nodeAuth` does **not** look at node status, owner status or key expiry. Those are
checked per endpoint (§4). The per-node rate limits of §3.1 run right after `nodeAuth`, before
any of the endpoint's own checks.

Node status effects ("active" means `policy.Snapshot.Active`: node status `active`, owner
exists with status `active`, and coordinator time strictly before `key_expires_at`;
`core/policy/policy.go:144-156`):

| Caller state | sync | renew | service-cert | ssh-cert / ssh-host-cert / gate | release, release files |
|---|---|---|---|---|---|
| active, strict, current certificate | 200 full map / 204 | 200 when due, else **429** (§7) | 200 | per 09/11 | per 10 |
| not active (quarantined, disabled, owner suspended, key expired), strict, current certificate | 200 **quarantined map** / 204 | 429 when not due, else 403 | 403 | 403 | allowed (per 10) |
| not strict (transferred/demoted), current certificate (only if the change was made without retiring the certificates; not by v0.5.8+ admin commands) | **409** | 200 if active, else 403 (never "not due") | 409 | 409 | allowed |
| renew-only certificate (expired ≤ 30 days, superseded, retired by transfer, demotion or rename, adoptable after a restore) | **409** | 200 if active (the earlier answer again where §7 step 2 applies), else 403; never "not due" | 409 | 409 | **409** |
| relay-tranche node | **403** | as the rows above | 403 | per 09/11 | allowed |
| deleted, or a certificate not on record for the node | 401 | 401 | 401 | 401 | 401 |

Any endpoint can additionally answer **429** when the node's bucket for it is empty (§3.1),
whatever its state (except the 401 and 409 cases that `nodeAuth` answers first).

---

## 3. Common request/response handling

- **Methods and routing.** Routes are registered with Go 1.22+ `http.ServeMux` method
  patterns (`server/coord/nodeapi.go:29-45`). A request to a known path with the wrong
  method gets **405** with an `Allow` header and the plain-text body
  `Method Not Allowed`; an unknown path gets **404** with plain-text
  `404 page not found`. These bodies are not JSON.
- **Request bodies.** The coordinator reads at most `MaxRequestBody` = 1 048 576 bytes
  (1 MiB) of the body (`core/api/api.go:47`, `server/coord/nodeapi.go:63-89`). A longer body
  is **silently truncated**, which then fails JSON parsing → 400. An empty body also fails
  parsing → 400 on endpoints that read a body (`gate` accepts an empty body, §4). `Content-Type`
  is not checked; clients SHOULD send `Content-Type: application/json` (the v0.5.12 client does,
  `client/control/control.go:175`). **New in v0.5.8:** the whole body MUST arrive within
  **15 s** of the handler starting to read it (`bodyReadTimeout`); a body that stalls fails the
  read → 400 `malformed request`. Endpoints that do not read
  a body (`renew`, `release`, release files) are not affected.
- **Success bodies** are a single JSON value followed by a newline (Go
  `json.Encoder.Encode`), `Content-Type: application/json`
  (`server/coord/nodeapi.go:47-51`).
- **Error bodies** (every non-2xx produced by the node API itself) are
  `Content-Type: application/json` with

  | JSON | Type | Required | Meaning |
  |---|---|---|---|
  | `error` | string | yes | human-readable message; not a stable machine code |

  (`core/api/api.go:580-583`, `server/coord/nodeapi.go:53-55`). Clients MUST branch on the
  HTTP status, not on the message text.
- **Headers on every response** (added by the web layer, `server/web/web.go:239-251`):
  `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store`, `Cross-Origin-Opener-Policy: same-origin`,
  `Permissions-Policy`, and `Strict-Transport-Security: max-age=63072000` when the origin
  is HTTPS — except the 421 of `-node-api-mesh-only` (§2.1), which is written outside the web
  layer. Informative for clients. Answers to `sync` also carry `Subspace-Sync-Caps` (§5.1.1).
- **Server timeouts:** `ReadHeaderTimeout` 10 s, `IdleTimeout` 2 min; no read/write
  timeout (long-polls hold the response open; bodies have the 15 s deadline above)
  (`server/cmd/hyperspace/listen.go:37-41`).
- **Rate limiting:** see §3.1. Since v0.5.7 **every** node endpoint is rate limited per node.
  Clients MUST still follow the backoff in §6.
- **Response size limits on the client:** the v0.5.12 client reads at most **64 MiB**
  (67 108 864 bytes) of any JSON response (`maxAnswer`, `client/control/control.go:54-58`;
  **4 MiB until v0.5.7**) and 1 MiB for `ssh-cert` (`client/control/control.go:418`). An answer
  one byte longer fails with `control: the coordinator's answer is larger than 64 MiB` instead
  of being cut off and failing to parse (`client/control/control.go:149-164`). A coordinator
  that serves v0.5.7 or earlier clients MUST keep a signed map response under 4 MiB (a map is
  about 3 kB per peer when it carries the ML-KEM keys); a larger one is truncated and fails to
  parse on those clients, which then back off and retry forever (§6).

### 3.1 Per-node rate limits (new in v0.3.x; extended in v0.5.6–v0.5.8)

Every node call is rate limited **per node id** (the certificate's `serialNumber`), with an
in-memory token bucket per (class, node) (`server/coord/limits.go:20-74,182-244`,
`server/coord/nodeapi.go:33-44,153-160`, `server/ratelimit/ratelimit.go:18-97`). A bucket starts
full (`burst` tokens), refills continuously at one token per `every`, and each call takes one
token:

| Endpoint | Class | Burst | Refill: one token every | Since |
|---|---|---|---|---|
| `POST /api/v1/node/renew` | renew | 3 | 1 h | v0.3.x |
| `POST /api/v1/node/ssh-host-cert` | host cert | 10 | 10 min | v0.3.x |
| `POST /api/v1/node/service-cert` | service cert | 10 | 5 min | v0.3.x |
| `POST /api/v1/node/ssh-cert` | SSH cert | 30 | 2 s | v0.3.x |
| `POST /api/v1/enroll/start` (per client address and network, 02 §3.6) | enroll start (tiered) | 10 (a new address starts with 3) | 20 s; a /56 twice, a /48 or IPv4 /24 four times the burst, start and rate | v0.3.x; tiered in v0.5.11 (until v0.5.10: burst 10, one per minute, per address) |
| `POST /api/v1/relay/sync` | relay sync | 30 | 2 s | v0.5.6 |
| `POST /api/v1/node/sync` (requests) | sync | 100 | 2 s | v0.5.7 |
| `POST /api/v1/node/gate` | gate config | 20 | 5 s | v0.5.7 |
| `POST /api/v1/node/release` | release | 10 | 1 min | v0.5.7 |
| `GET /api/v1/node/release/…` (each request, range requests included) | release file | 6 | 30 min | v0.5.7 |

- A refused call gets **429** with header `Retry-After: <ceil(seconds until the next token)>`
  and `{"error":"too many requests; try again in <n>s"}`; the endpoint's own checks (including
  409 for a non-strict caller) are not reached.
- The token is taken even if the call then fails for another reason (403, 409, 400, a 429 "not
  due" renewal, a 428 touch request, a 428 "report needed" sync).
- At most 20 000 keys per class are tracked; the least recently used is forgotten (which only
  loosens its limit). All buckets are lost on a coordinator restart.

Further buckets pace `sync` without ever refusing a request
(`server/coord/limits.go:52-65`, `server/coord/coord.go:529-570`):

| What | Class | Burst | Refill | Effect when empty |
|---|---|---|---|---|
| network maps **built** for one node (§5.4) | sync map | 30 | 3 s | the request waits inside its long-poll until a token is there, then gets the map that is current by then (v0.5.2–v0.5.5: maps sent; v0.5.8: maps built) |
| **changes** to what a node reports about itself that reach other nodes' maps (§5.3 step 5) | sync change | 20 | 30 s | the change is held back: the coordinator keeps the node's previous report (only `last_seen` moves) until a later sync of the node finds a token (v0.5.6) |
| a new **`instance` or `client_version`** in a node's report (each has every peer that may open connections to the node start a new key exchange) | sync identity, per node | 5 | 5 min | both are held at their old values in maps; the rest of the change goes through (v0.5.11) |
| changes of **all nodes of one owner** together, on top of the per-node bucket | sync owner, per owner | 100 | 2 s | as for "sync change": the node's previous report is kept (v0.5.11) |

A sync is also subject to the "one long-poll per node" rule of §5.4.

A replacement coordinator SHOULD limit these calls similarly; the numbers above are what v0.5.12
clients are known to stay within in normal operation (renewal ≈ once every 4 days, host
certificates on daemon start and sshd changes, service certificates on `subspace cert issue`, one
sync per map received or per 55 s, one gate poll per 55 s per gate node, six ranged requests per
update at most). Clients MUST treat 429 as transient and SHOULD honour `Retry-After`.

**Interop note:** no upstream client reads `Retry-After`. The v0.5.12 client retries a failed
renewal after 1 minute, doubling to 1 hour (§7.1; v0.5.7 and earlier: every 30 s, so a client
whose renewals kept failing made 3 calls and then one per hour got through, the rest getting
429 and being logged as `certificate renewal: … (HTTP 429)`). A 429 on `sync` is retried with
the error backoff (§6.1).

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
| POST | `/api/v1/node/gate` | node, strict, gate tranche | `GateConfigRequest`, `{}` or empty | 200 `GateConfig`; 204 (long-poll, v0.5.8) | 400, 401, 403, 409, 421, 429, 503 | 11 |
| POST | `/api/v1/node/release` | node | `{}` (ignored) | 200 `ReleaseResponse` | 401, 404 none published, 409, 421, 429, 500 | 10 |
| GET | `/api/v1/node/release/{version}/{platform}/{name}` | node | — | 200 binary (`application/octet-stream`; gzip-encoded when the request accepts it and has no `Range`, else Go `http.ServeContent`, so also 206 for `Range`, 304 for `If-Modified-Since`/`If-None-Match`, 416, and `HEAD`) | 401, 404, 409, 421, 429 | 10 |
| POST | `/api/v1/relay/sync` | node, strict, relay tranche | `RelaySyncRequest` | 200 `RelaySyncResponse`; 204 | 400, 401, 403, 409, 421, 429, 503 | 08 |

421 appears only with `hyperspace serve -node-api-mesh-only` and a request not under the mesh
SNI (§2.1). 429 is the per-node rate limit (§3.1) on every node endpoint, and on `sync` and
`gate` also "replaced by a newer request" (§5.4). 409 on any node endpoint but `renew` also
means a renew-only certificate (§2.3).

Sources: `server/coord/nodeapi.go:29-45`, `core/api/api.go:34-50,412,675`; handlers in
`server/coord/{nodeapi,renew,ssh,gate,release,relay}.go`. Status details for referenced
endpoints, for the index only:

- `ssh-cert` (`server/coord/ssh.go:200-371`): 409 not strict; 400 malformed JSON, bad
  `public_key`, or (v0.5.8) a `principal` that is not a POSIX login name; 403 target unknown or
  not visible (one answer for both since v0.5.6), policy denies, or principal not granted;
  **428** with an `SSHCertResponse` carrying `approve_url` and `approval` when a key touch
  is required and not yet approved (this 428 body is *not* an error object; at most 16
  pending touch approvals per calling node, the oldest dropped first, 09); **409**
  `calling node has no mesh address` (only for a caller without a mesh address, after
  policy has allowed it); 500 CA missing or signing failure.
- `ssh-host-cert` (`server/coord/ssh.go:435-486`): 409; 400 malformed or bad host key;
  403 node not active; 500 CA missing/signing. The response carries `fqdn` (09).
- `gate` (`server/coord/gate.go:67-135`): 409; 503 `route assertion key not ready`; 400
  `malformed request` (a body that is neither empty nor JSON); 403 unless the caller is an
  **active** node in a **gate** tranche. **Changed in v0.5.8:** the request may carry
  `GateConfigRequest` (`core/api/api.go:677-692`):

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
  `replaced by a newer poll from this node`. Without both fields (an empty body or `{}`, as
  every client before v0.5.8 sends) the configuration is returned at once, every time. Its
  `version` is, since v0.5.8, a digest of the configuration without its times (never 0; until
  v0.5.7 the map version counter of §5.5): callers MUST compare it for equality only. The lease
  is 10 min (`server/coord/gate.go:26`). Details in 11.
- `release` / release files (`server/coord/release.go:393-443`): no strict or status
  check beyond `nodeAuth`; 404 when nothing is published or the file is not found. Since v0.5.8
  a file is answered with `Content-Encoding: gzip` (and `Vary: Accept-Encoding`) when the request
  has `Accept-Encoding: gzip`, no `Range`, and the release was published with a compressed copy
  (10).
- `relay/sync` (`server/coord/relay.go:363-422`): 409; 503 `relay ticket key not ready`;
  400; 403 unless an active relay; long-poll identical in shape to the pre-v0.5.7 §5.4 (answers
  when `version != known_version`, else 204 at the deadline), waking on store commits and expiry
  instants. Its `version` is a digest since v0.5.8: equality only (08).

---

## 5. `POST /api/v1/node/sync`

The node's long-poll for its network map. It doubles as the node's state report
(endpoints, ports, observed peer addresses, versions).

### 5.1 Request: `SyncRequest` (`core/api/api.go:112-163`)

| JSON | Type | Encoding | Presence | Meaning |
|---|---|---|---|---|
| `known_version` | uint64 | number | always | `version` of the map the node currently applies; `0` = none |
| `endpoints` | []AddrPort | strings | omitempty | the node's own local candidate addresses, **in preference order** |
| `wg_port` | uint16 | number | always | the node's WireGuard UDP listen port |
| `pq_port` | uint16 | number | always | the node's PQ-exchange UDP port (v0.5.12 client: `wg_port + 1`). Since v0.5.11 the coordinator keeps it only if it is `wg_port + 1`, or ≥ 1024 and ≠ `wg_port` (§5.3) |
| `ssh_port` | uint16 | number | omitempty | port of the daemon's managed sshd on the mesh address; 0/absent = not running. The coordinator keeps it only if it is 22, 822 or ≥ 1024 (§5.3; v0.5.11: 22 or ≥ 1024) |
| `observed` | []ObservedEndpoint | objects | omitempty | where this node currently sees its peers (§5.2). Since v0.5.8 an observation only *confirms* an address the peer reported itself and adds none (04 §6.3) |
| `mapped` | []AddrPort | strings | omitempty | this node's public mapping(s) as relays report them (userspace datapath only) |
| `nat` | string | — | omitempty | `""`, `"none"`, `"endpoint-independent"`, `"symmetric"`, `"unknown"` |
| `client_version` | string | — | always | the client release, e.g. `"v0.5.12"` |
| `ssh_host_legacy` | bool | — | omitempty | `true` when the system sshd was configured by a pre-v0.3.0 `subspace ssh setup-host` (it accepts only plain-login SSH principals). Since v0.5.7 the coordinator does nothing with it, and since v0.5.11 it does not even keep it: SSH certificates never carry the plain login any more (09). Diagnostic only; a host that still reports it needs `setup-host` run again |
| `datapath` | string | — | always | `"kernel"` or `"userspace"` |
| `os` | string | — | always | Go `GOOS`, e.g. `"linux"`, `"darwin"` |
| `arch` | string | — | always | Go `GOARCH`, e.g. `"amd64"`, `"arm64"` |
| `caps` | []string | strings | omitempty | **new in v0.5.8.** Optional protocol features this client understands (§5.1.1) |
| `report_hash` | bytes | base64 (std, padded) of 32 bytes | omitempty | **new in v0.5.8.** Stands for all the report fields when they are what the coordinator last accepted from this node (§5.1.2) |
| `need_kem` | bool | — | omitempty | **new in v0.5.8.** Asks for every peer's ML-KEM key in full (§5.1.3) |
| `instance` | string | — | omitempty | **new in v0.5.8.** A random token the daemon makes each time it brings the tunnel up (v0.5.12 client: 8 random bytes as 16 lowercase hex digits, `client/daemon/daemon.go:533-541`); part of the report. The coordinator passes it to the peers that may open connections to this node (`Peer.instance`, 04 §5.4 and §12.5), which re-key at once when it changes |

`ObservedEndpoint` (`core/api/api.go:825-829`):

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
  "client_version": "v0.5.12",
  "datapath": "kernel",
  "os": "linux",
  "arch": "arm64",
  "caps": ["kem-hash", "report-hash"],
  "instance": "5f0c2a9be41d7730"
}
```

#### 5.1.1 Sync capabilities (new in v0.5.8)

Optional features of the sync exchange are negotiated by name, in both directions
(`core/api/api.go:165-201`, `server/coord/nodeapi.go:171-173,180`):

| Name | Client lists it in `caps` when | Coordinator lists it in `Subspace-Sync-Caps` when |
|---|---|---|
| `kem-hash` | it keeps its peers' ML-KEM keys and accepts `mlkem_static_sha256` in place of a key it was sent before (§5.1.3) | it may send keys by hash |
| `report-hash` | it may send `report_hash` instead of an unchanged report (§5.1.2) | it reads `report_hash` |

- The coordinator MUST use a feature only with a client whose request lists it, and MUST
  ignore capability names it doesn't know. The v0.5.12 coordinator sets the response header
  `Subspace-Sync-Caps: kem-hash, report-hash` on every answer to a sync that got past the
  strictness check (200, 204, 400, 403, 428, 429 "replaced", 500; not on 401, on the 409s, on
  the rate-limit 429 or on 421).
- The header value is a comma-separated list; a receiver splits every header line at commas,
  trims spaces and compares names exactly (`api.HasCap`). Unknown names MUST be ignored.
- A coordinator before v0.5.8 sends no such header and ignores `caps`, `report_hash`,
  `need_kem` and `instance` as unknown fields.

#### 5.1.2 The report by hash (new in v0.5.8)

An idle node's report, with one observation per peer, is most of what it sends. A client that
lists `report-hash` MAY replace an unchanged report by its hash:

- **Digest.** `report_hash` = SHA-256 over the JSON encoding of the full `SyncRequest` with
  `known_version` set to 0 and `report_hash` and `need_kem` removed (`api.ReportDigest`,
  `core/api/api.go:203-211`). **Interop note:** the coordinator computes the digest it stores
  from the request **as it parsed it**, re-encoded by Go's `encoding/json`
  (`server/coord/nodeapi.go:209-210`): fields in the order of the table in §5.1, `omitempty`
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
  (`client/control/control.go:306-307`). The coordinator looks up the report it last stored for
  the node (in memory; one per node, replaced by every full report); if its digest equals
  `report_hash` it proceeds as if that report had been sent again (§5.3 step 4, with the
  address of *this* request as `public`).
- **428.** If the coordinator holds no report with that digest (it restarted, or the last full
  report was another one) it answers **428** `{"error":"no report on record under this hash;
  send the report in full"}` (`api.SyncReportNeeded`, `server/coord/nodeapi.go:200-207`), and
  the client MUST repeat the request with the full report.
- **When a client may send the hash.** A client MUST NOT send `report_hash` unless the sync
  it made **immediately before** was answered 200 or 204 **with `report-hash` listed in
  `Subspace-Sync-Caps`**, and the report has the same digest as the one sent or named in that
  sync. A coordinator from before v0.5.8 ignores the field and would take a by-hash request
  for a report with nothing in it (ports 0, no endpoints, empty `client_version`). The v0.5.12
  client therefore sends the report in full on a new control client (every start, every
  certificate renewal, every network change or wake, every 401), whenever the report changed,
  and after any sync that failed or was cut short; it reads the capability list from every 200
  or 204 answer to a sync, **including an empty one** (a coordinator put back to an older
  version) (`client/control/control.go:181-188,265-323`).
- **Repeated 428.** A coordinator that answers 428 twice in a row to by-hash requests (it may
  compute the digest differently) gets full reports for 15 minutes, 15 minutes longer for each
  further time in a row up to 16×; a by-hash sync that is answered resets the count
  (`client/control/control.go:48-51,313-318`).

#### 5.1.3 ML-KEM keys by hash (new in v0.5.8)

A peer's ML-KEM-768 public key (1184 bytes, 1580 base64 characters) never changes for a node
id and is most of a map. To a client that lists `kem-hash`, the coordinator MAY send a peer
with `mlkem_static_sha256` (base64 of the 32-byte SHA-256 of the key, `api.KEMHash`) **in place
of** `mlkem_static_pubkey`, for peers whose key the node was sent in the map it holds
(04 §5.3). Transport-level rules (`core/api/api.go:213-238`,
`client/control/control.go:325-379`, `client/daemon/sync.go:312-354`,
`server/coord/nodeapi.go:267-280,333-354`):

- A client that lists `kem-hash` MUST keep, per peer node id, the ML-KEM key it was last sent,
  and persist those keys next to the stored signed map (the stored map may itself name keys by
  hash; 12 §12.5.1). On receiving a verified map it fills in every peer that
  has no `mlkem_static_pubkey` but has `mlkem_static_sha256` from its kept keys, using a kept
  key **only if its SHA-256 equals the hash named**.
- If any such peer is left without a key, the client MUST NOT apply or store that map: it
  keeps the map it holds and syncs again with `need_kem: true` and the `known_version` it
  actually holds. The coordinator answers such a request with a map that carries every key in
  full (subject to the pacing of §5.4). If a map requested with `need_kem` still lacks keys, the
  v0.5.12 client records `the coordinator's network map names <n> ML-KEM keys by a hash this
  node holds no key for, also when asked for the keys; keeping the map held` and retries with
  the error backoff, still with `need_kem`.
- When a map is applied, the kept keys become exactly the keys of that map's peers (keys of
  nodes that are no longer peers are forgotten).
- The coordinator sends a key by hash only when all of these hold: the request lists
  `kem-hash`; the coordinator's record of the map it last sent this node has the request's
  `known_version` and lists that peer; and the request does not set `need_kem`. It treats a
  request as "the node lost its map" (and sends everything in full, §5.4) when the request does
  not list `kem-hash` although the map last sent named keys by hash (a daemon put back to a
  build from before v0.5.8 starts from its stored map and that map's version).
- A client that does not list `kem-hash` always gets every key in full, as before v0.5.8.

### 5.2 What a client sends (v0.5.12 behaviour; normative where marked)

Built anew for every sync (`client/daemon/sync.go:148-172`):

- `endpoints`: every address on every interface that is up and not loopback, excluding
  link-local, `100.64.0.0/10` (CGNAT/Tailscale) and IPv4 `/32` (point-to-point tunnel)
  addresses, each paired with `wg_port`; the address the OS uses as the source for the
  default route (UDP "connect" to `192.0.2.1:9`) is moved to the front; then the list is
  cut to **8** entries (`client/daemon/daemon.go:820-861,1577`). Order is the node's
  preference and the coordinator preserves it (§5.3).
- `observed`: for each WireGuard peer whose current endpoint is valid, not a relay
  virtual address, not loopback, and whose last handshake is at most **15 minutes** ago
  (v0.5.7; 150 s before, which made an idle session's observation come and go every other
  minute), one entry `{peer: <node id from the current map>, addr: <that endpoint>}`,
  **sorted by `peer`, then `addr`** (v0.5.2–v0.5.5) (`client/daemon/daemon.go:1542-1573`).
- `mapped` and `nat`: only on the userspace datapath (from the relays, see 07)
  (`client/daemon/sync.go:168-170`). A v0.5.12 Linux node behind NAT uses the userspace
  datapath by default (02 §3.2), so it reports them too.
- `ssh_port`: the managed sshd's current port, 0 if not running.
- `ssh_host_legacy`: whether `/etc/ssh/sshd_config.d/50-subspace.conf` exists without an
  `AuthorizedPrincipalsCommand ` line (`client/sshd/sshd.go:677-687`).
- `caps`: `kem-hash` always, and `report-hash` added by the control client; `instance`: this
  session's token; `need_kem`: §5.1.3.
- A client MUST emit its report deterministically: the same state MUST give the same bytes on
  every sync (in particular `observed` in a canonical order, e.g. sorted by `peer`, then
  `addr`). Otherwise the report-by-hash of §5.1.2 never applies, and against a coordinator
  before v0.5.2 every reordered list counted as a change that woke every long-poll in the mesh.
  **Interop note:** clients up to v0.5.1 list `observed` in a random order (they iterate a Go
  map); the v0.5.12 coordinator sorts what it stores (§5.3), so they no longer cause map
  traffic.

### 5.3 Coordinator processing (`server/coord/nodeapi.go:162-216`)

In this order:

1. If not strict → **409** `{"error":"node identity changed; renew the node certificate"}`
   (body not read).
2. Set the `Subspace-Sync-Caps` response header (§5.1.1). Parse the body (§3) → **400**
   `{"error":"malformed request"}` on failure.
3. If the caller's node is in the relay tranche → **403**
   `{"error":"relays are not mesh peers; use /api/v1/relay/sync"}`.
4. Establish the node's report. If `report_hash` is non-empty: the stored report with that
   digest, or **428** (§5.1.2). Otherwise read it from the request and store it, with its
   digest, for later by-hash syncs (`server/coord/nodeapi.go:376-412`,
   `server/coord/coord.go:599-621`). The node's live state is kept **in memory only** (not in
   the persistent store, not audited) (`server/coord/coord.go:126-144`):
   - `wg_port` copied; `last_seen` = now. `ssh_host_legacy` is not kept (v0.5.11; until v0.5.10
     it was copied and never used).
   - `pq_port` (v0.5.11): kept if non-zero and either `wg_port + 1` (with `wg_port` ≠ 0) or
     ≥ 1024 and ≠ `wg_port`; anything else becomes `0`, and peers then reach the node's PQ
     exchange only through the relay path until its own messages show where it is
     (`cleanPQPort`, `server/coord/nodeapi.go:446-456`). Until v0.5.10 any value was copied.
   - `ssh_port` (v0.5.11, **changed in v0.5.12**): kept if 22, 822 or ≥ 1024; anything else
     becomes `0` (no managed sshd) (`cleanSSHPort`, `server/coord/nodeapi.go:457-465`). 822 is
     the managed sshd's fallback port (09 §5.2); a v0.5.11 coordinator turned it into `0`, so a
     node on 822 was announced to peers without a managed sshd.
   - `client_version`: kept if empty or, after ASCII lower-casing, 1–64 bytes of `a-z`, `0-9`,
     `.`, `-`, `+`, `_`; anything else becomes `""` (`cleanVersion`,
     `server/coord/enroll.go:151-158`). (v0.2.x stored any string.)
   - `instance` (v0.5.8): kept if empty or 1–32 bytes of `a-z`, `0-9` (no upper case);
     anything else becomes `""` (`cleanInstance`, `server/coord/enroll.go:160-167`).
   - `datapath`: kept only if `kernel` or `userspace`; anything else becomes `""`
     (`server/coord/nodeapi.go:467-474`). (v0.2.x stored any string.)
   - `nat`: kept only if one of `none`, `endpoint-independent`, `symmetric`, `unknown`;
     anything else becomes `""` (`server/coord/nodeapi.go:476-483`).
   - `endpoints`: each entry is unmapped (`::ffff:a.b.c.d` → `a.b.c.d`) and kept if *usable*
     (below), not already present, and fewer than **16** kept so far; order preserved
     (`server/coord/nodeapi.go:386-391`, `server/coord/netmap.go:26`). (v0.2.x kept any valid
     address, including port 0, loopback and link-local, and did not unmap.)
   - `observed`: for each entry, the address is unmapped (`::ffff:a.b.c.d` → `a.b.c.d`);
     it is dropped if `peer` is empty, equals the caller's own id, the address is not
     *usable* (below), it duplicates an earlier kept entry, or **64** are already kept.
     Unknown peer ids are kept here and filtered later (04 §6.2). The kept entries are then
     **sorted by `peer`, then `addr`** (v0.5.2–v0.5.5; `server/coord/nodeapi.go:392-404`).
   - `mapped`: each entry is unmapped (v0.5.11; before, it was not) and kept if usable, not a
     duplicate, and fewer than **8** kept.
   - *Usable* (`server/coord/nodeapi.go:414-444`): valid, port ≠ 0, and the (unmapped) IP has
     no zone (v0.5.7), is not unspecified, multicast, loopback, link-local unicast, link-local
     or interface-local multicast, and lies in none of the deployment's mesh ranges
     (`mesh_cidr`, v0.5.7) and (**v0.5.11**) none of these ranges no node is reached at:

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
     instead; v0.5.12 terminates TLS itself.
5. Replace the node's live state (`server/coord/coord.go:520-597`). It counts as changed when
   there was none, or when any of `client_version`, `instance`, `endpoints`, `public`,
   `wg_port`, `pq_port`, `ssh_port`, `observed`, `mapped` (v0.5.8: the list itself, because a
   peer's observation may confirm an entry) or the node's *mapped candidates* changed. The
   mapped candidates are empty unless `nat` is `endpoint-independent`; then they are the
   `mapped` entries whose IPv4 address equals `public` (v0.5.8), or (**v0.5.11**) that are
   IPv6 and lie in the /64 of `public` or of one of the node's reported `endpoints`
   (`server/coord/coord.go:146-182`; a relay's word for a mapping is not taken for any other
   host. Until v0.5.10 every IPv6 mapping was taken). `last_seen`, `datapath` and `nat` by
   itself do not count.
   `endpoints` and `mapped` are compared in order. Then:
   - a **changed** report of a node that is **not active** (quarantined, disabled, owner
     suspended, keys expired: it is in nobody's map) is stored without raising the version
     (v0.5.6);
   - first (**v0.5.11**), if the node is active, had a state, and its `instance` or
     `client_version` differs from the stored one, a token is taken from its *sync identity*
     bucket (§3.1: burst 5, one per 5 min). Without one, both fields keep their old values
     and the rest of the report is processed as below. Peers then keep the node's old
     `instance` (04 §5.4) and old version until a token is free, so they neither re-key at
     once after the node's restart nor switch wire forms;
   - otherwise a changed report (other than a node's first since the coordinator started)
     takes a token from the node's *sync change* bucket (§3.1: burst 20, one per 30 s) and,
     **since v0.5.11**, one from its owner's *sync owner* bucket (burst 100, one per 2 s,
     shared by all of the owner's nodes). Without both, the previous state is kept, with only
     `last_seen` updated, and nothing else happens; the change is taken up by a later sync of
     the node (v0.5.6);
   - otherwise the state is stored, the **live-state counter** is incremented and every
     waiting long-poll wakes. **Since v0.5.11** the wake is gathered: the first change starts a
     500 ms window (`ChangeDebounce`) and every waiting sync wakes once at its end for all the
     changes in it (`server/coord/coord.go:571-597`). The version counts each change at once;
     only the wake is delayed.
6. Long-poll (§5.4).

### 5.4 Long-poll semantics

Rewritten between v0.5.2 and v0.5.8 so that one node's reports, a commit, or a misbehaving
node no longer make the coordinator build, sign and send a full map to every node each time
(`server/coord/nodeapi.go:218-374`, `server/coord/limits.go:78-180`, `core/api/api.go:48`):

```
slot := the node's one sync slot; an older waiting sync of the same node is ended:
        429, Retry-After: 1, {"error":"replaced by a newer sync from this node"}   (v0.5.7)
deadline := now + LongPoll            (LongPoll = 55 s, api.DefaultLongPoll)
if the coordinator started less than StartHold (5 s) ago and known_version != 0:
        wait until StartHold has passed                                              (v0.5.8)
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
            since v0.5.11 the public ticket key the bundles will be signed with)
        same := last exists and digest == last.digest
        if same and !lost and !stale:
            known := ver                                  # nothing new for this node: wait on
        else if same and lost and last was a resend and now − last.sentAt < ResendEvery (1 min):
            known := ver; pending resend limit until last.sentAt + 1 min           (v0.5.8)
        else:
            fill in ML-KEM keys (by hash where §5.1.3 allows), sign tickets and map,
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
  differs only in `version`, `issued`, `lease_expires` and ticket times (v0.5.7; until v0.5.6
  every version change anywhere in the mesh sent every waiting node a full signed map). **Since
  v0.5.11** a rotated relay ticket key (08) makes every map new, so that nodes get bundles
  signed with the new key (`server/coord/limits.go:163`).
- **Lease refresh (v0.5.7).** A node that holds the map last sent gets it again, freshly
  issued, once that map's lease is half over (12 h before `lease_expires`), at its next wake or
  its next request. This resolves the idle-lease interop note of earlier versions (§5.5).
- **`known_version` is still compared for inequality** with the current version (since v0.2.1);
  a 200 answer's `version` is the coordinator's current version, which the node echoes next
  time. Because a version that changes nothing for the node is not sent, the node's
  `known_version` normally lags behind the coordinator's version; that is expected.
- **One sync per node (v0.5.7).** A node's new sync request ends its previous waiting one with
  the 429 above; a client MUST NOT hold more than one sync open and MUST treat that 429 as an
  ordinary transient answer.
- **Pacing (v0.5.2–v0.5.5, extended in v0.5.8).** At most 30 maps at once and then one every
  3 s are built for one node; a request that finds no token waits inside its long-poll and may
  end in 204.
- **Resend limit (v0.5.8).** A node that keeps saying it does not hold the map it was last
  sent (same content) is sent it once more at once, then at most once per minute.
- **Start hold (v0.5.8).** For the first 5 s after it starts, a coordinator makes requests
  with a non-zero `known_version` wait, so that nodes get one map after the others have
  reported in rather than one per report.
- 204 means "nothing new for this node". It carries no body.
- `LongPoll` MUST be below the client's response-header timeout (70 s in v0.5.12, §6.4);
  v0.5.12 uses 55 s and it is not configurable.
- **500** `{"error":"..."}` if building or signing the map fails (e.g. the node was
  deleted between authentication and build: `"node not found"`; or ticket signing fails).
  **Since v0.5.11** a failure in the store or the CA is logged and answered with the generic
  `{"error":"the coordinator could not complete this request; try again later"}`; only the
  coordinator's deliberate refusals keep their own text (`publicErr`,
  `server/coord/nodeapi.go:539-570`). The same applies to `enroll/poll` and `service-cert`
  (§8). Clients MUST NOT parse error texts (§3).

### 5.5 Map versions

- `version()` = *store state sequence* + *live-state counter*
  (`server/coord/coord.go:633-640`). The store state sequence is the sequence number of the
  last commit of the coordinator's write-ahead log that changed a *watched* table
  (`Store.Watch`, `server/store/store.go:432-443`): admin actions, enrollments, renewals,
  service certificates, touch-approved SSH certificates, …. Commits that only append to the
  audit or SSH-issuance journal — `ssh.host-cert` and `ssh.cert` without a touch — **do not**
  raise it (since v0.3.x), and **since v0.5.8** neither do commits that only touch the tables
  marked unwatched: `credential` (sign counts), `session`, `reglink`, `relayusage` (relay usage
  reports), `renewal` and `restore` (13 §13.2.2). After a restart it equals the
  last such commit's sequence. The live-state counter is in memory; since v0.2.1 it
  starts at the coordinator's wall clock in **Unix milliseconds** when the process starts
  (`server/coord/coord.go:202-205`), so in practice versions keep growing across restarts (the
  new start value exceeds the old one by the milliseconds elapsed, which outweighs the
  live-state increments the previous process made, unless it made more than one per
  millisecond on average or the clock stepped back).
- **Expiry instants (v0.5.6).** The live-state counter is also incremented, and every waiting
  sync, gate poll and relay sync woken, at the instant something expires by the clock alone: a
  pinhole ends, an active route reaches its review date, or an active node's keys expire
  (`server/coord/coord.go:404-438`, `core/policy/policy.go:158-184`). Until v0.5.5 a destination
  kept accepting on an expired pinhole or route until an unrelated change or its lease came
  along. A replacement coordinator MUST send the affected nodes a new map at such an instant.
- Within one coordinator process both summands only grow, so versions are strictly
  increasing across the maps a node receives. A map's `version` is the value of `version()`
  at build time.
- The version is global, not per node; two nodes' maps of the same version are built from
  the same store state and live state.
- A client MUST treat `version` as opaque except for echoing it as `known_version`. Clients
  apply verified maps regardless of their version (no monotonicity check on `version`), but
  the v0.5.12 client refuses a map whose **`issued`** time is earlier than the `issued` of the
  map it currently applies (§5.6) (`client/daemon/sync.go:327-333`).
- **Restart behavior (since v0.2.1):** because the live-state counter starts at the
  clock and the long-poll answers any version difference, a node holding a map from before a
  coordinator restart receives the current map on its next sync (a restarted coordinator has no
  record of what it sent, so every node "lost" its map, §5.4; after the 5 s start hold).
  **Interop note:** v0.2.0 coordinators started the counter at 0 and answered only
  `ver > known_version`, so nodes could stall with stale maps after a restart (see the v0.2.0
  contract). Versions may still go *down* if the coordinator's clock steps backwards across a
  restart; v0.5.12 coordinators answer anyway and clients accept the version. A replacement
  coordinator MUST answer whenever the node does not hold the map last sent to it and SHOULD
  keep versions increasing across restarts.
- **Idle lease (resolved in v0.5.7).** A v0.5.7 or later coordinator re-issues a node's map
  once the lease of the one it holds is half over (§5.4), at the node's next request or wake;
  an idle mesh therefore no longer fails closed every 24 h. **Interop note:** a v0.5.6 or
  earlier coordinator only sends a map when the version changes; with no commit and no
  live-state change for 24 h every client's lease expires, the client fails closed and sends
  `known_version: 0` on its next poll, which restores service within roughly one long-poll
  period. All client versions accept a re-issued map.

### 5.6 Response 200: `SignedNetMap` (`core/api/api.go:240-270`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `payload` | bytes | base64 (std, padded) | the UTF-8 JSON encoding of a `NetMap` (04 §8) |
| `sig` | bytes | base64 (std, padded) | 64-byte Ed25519 signature |

Signature: `sig = Ed25519.Sign(coordinator_identity_key, "subspace-netmap-v1\x00" || payload)`
where the context is the 19 ASCII bytes `subspace-netmap-v1` followed by one 0x00 byte, and
`payload` is the exact decoded byte string (no re-serialization). The coordinator identity
key is the Ed25519 key whose public half (32 bytes) the node received as
`coordinator_key` at enrollment (02, 01).

A client MUST (`client/daemon/sync.go:312-354`):

1. base64-decode `payload` and `sig`;
2. reject the map unless the pinned key is exactly 32 bytes and
   `Ed25519.Verify(pinned, context || payload, sig)` holds;
3. JSON-decode `payload` (unknown fields ignored);
4. reject the map unless `self.node_id` equals its own node id
   (`client/daemon/sync.go:323-326`);
5. reject the map if its `issued` is earlier than the `issued` of the map it currently applies
   (new in v0.3.0; `client/daemon/sync.go:330-333`, `newerMap` at `client/daemon/sync.go:356-372`),
   so a correctly signed older map replayed within its lease cannot undo a quarantine or a
   revocation. Equal `issued` is accepted. A lease-expiry replacement map (§6.3, zero `issued`)
   never blocks a later map. **Exception (new in v0.4.0):** if the held map's `issued` is more
   than 5 minutes ahead of the client's clock (it came from a coordinator whose clock ran
   ahead), a map whose `issued` is within 5 minutes of the client's clock is accepted;
6. (clients that list `kem-hash`, v0.5.8) complete the map's ML-KEM keys from the keys kept;
   if one is missing, neither apply nor store the map and ask again with `need_kem` (§5.1.3).
   This is not a rejection: no error is recorded and the next sync follows at once (subject to
   the 1 s gap of §6.1).

A rejected map MUST NOT be applied. (v0.5.12 records the error
`received a network map not signed by the pinned coordinator key; ignoring it`, or for step 5
`received a network map issued <time>, older than the current one (<time>); ignoring it (is the
coordinator's clock wrong?)`, and polls again after the error backoff, §6.1.)

Example (payload abbreviated):

```json
{"payload":"eyJ2ZXJzaW9uIjo0MTgyLCJpc3N1ZWQiOiIyMDI2LTExLTIwVDAzOjA0OjA1LjEyMzQ1NloiLC4uLn0=","sig":"q8C3…(88 chars)…=="}
```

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
| 428 | error | `report_hash` names no report the coordinator holds (§5.1.2); v0.5.8 |
| 429 | error, `Retry-After` | per-node sync rate limit (§3.1), or `replaced by a newer sync from this node` (§5.4); v0.5.7 |
| 500 | error | map build or signing failed |
| (TLS failure) | — | presented certificate fails handshake verification (§2.2) |

A non-active (quarantined, disabled, owner-suspended or key-expired) node is **not**
refused: it gets 200 with a map whose `quarantined` is `true` and which has no peers,
relays or tickets (04 §7.3). Its sync still updates its live state (without waking anyone,
§5.3 step 5).

---

## 6. Client sync loop (normative for interop where marked)

Source: `client/daemon/sync.go:174-310`. Rewritten in v0.5.8.

### 6.1 Loop

```
backoff := 0; reject := 0; need_kem := false
while the tunnel is up:
    sleep `wait` if one was set below (a resync request, §6.5, ends the sleep at once)
    wait for a renewal that is under way (§7.1), then take the current control client
    known := current map's version, or 0 if none
    POST /api/v1/node/sync — full report, or its hash (§5.1.2); cancellable, see §6.5
    cancelled for a resync → loop at once (no 1 s gap)
    200 → verify (5.6 steps 1–4) and check order (5.6 step 5);
          on verify failure or older map: record error, FAIL
          keys missing (5.6 step 6): need_kem := true (if it already was: record error, FAIL)
          otherwise need_kem := false; backoff := 0; reject := 0;
              apply (04 §12), persist the SignedNetMap and the kept ML-KEM keys
    204 → clear the recorded sync error; reject := 0;
          if the answer came in under 5 s (the coordinator did not hold the poll): FAIL
          else backoff := 0
    409 → POST /api/v1/node/renew (§7); on failure record the error, FAIL
    401 → fail closed (§6.3: the closed form of the held map, at once); make a new control
          client from the certificate in the state file;
          if that certificate is another one than the one refused (a renewal finished while
              the sync was on its way): sync again at once, once;
          else reject := min(max(2·reject, 30 s), 15 min); wait := reject; record
              "the coordinator refuses this node's certificate (...) ... asks again every <wait>"
    anything else (network error, TLS failure, 400, 403, 421, 428 twice, 429, 500,
          answer over 64 MiB) → record "sync: <error>", FAIL
    in every case: the next sync starts no sooner than 1 s after this one started

FAIL: backoff := min(max(2·backoff, 1 s), 60 s); wait := backoff
```

- A client MUST fail closed on 401 (remove all peers and stop using relays). It MUST NOT
  keep polling with the rejected certificate in a tight loop. **Changed in v0.5.8:** the
  v0.5.12 client no longer *stops* its sync loop on 401; it keeps asking, 30 s after the first
  refusal and then doubling to every 15 minutes, for as long as the tunnel is up, because what
  went wrong may be put right on the coordinator (a restore, an admin action). v0.5.7 and
  earlier clients stop until the daemon is restarted. A client MAY do either; it MUST NOT
  re-enroll by itself.
- A client MUST back off exponentially on errors; v0.5.12 uses 1 s doubling to a cap of
  60 s, no jitter.
- A client MUST NOT start syncs less than 1 s apart, whatever the answers (v0.5.8; `syncGap`),
  and SHOULD treat a 204 that arrives within 5 s as a failure for backoff purposes (a
  coordinator or middlebox that answers 204 at once otherwise makes the loop spin).
- After a 200 or a held 204 the next poll starts immediately (subject to the 1 s gap).

**Interop notes (v0.5.12 client and its predecessors):**

- On 409 followed by a failing renewal (e.g. 403 because the node is also not active, or 429
  from the renewal rate limit, §3.1), v0.4.1 and later back off (1 s doubling to 60 s).
  v0.4.0 and earlier clients re-poll immediately, a tight 409/renew loop until the
  condition changes; a v0.5.7 or later coordinator bounds it with the sync rate limit (§3.1).
- On a map that fails verification, or a correctly signed map that is *older* than the
  applied one (§5.6 step 5), v0.3.x clients re-polled immediately with the same
  `known_version`: a tight loop. **v0.4.0 and later apply the error backoff (1 s doubling to
  60 s) to both.** The older-map case arises when the
  coordinator's clock went backwards (e.g. restarted with a wrong clock, or a replacement
  coordinator restored on a host whose clock is behind): every node holding a map `issued`
  later than the coordinator's current time refuses each new map until the coordinator's clock
  passes that `issued` or the node's lease expires (≤ 24 h; the lease-expiry replacement map of
  §6.3 has a zero `issued`, so the next map is accepted). Coordinators MUST keep `issued`
  monotonic across restarts in practice (a correct clock suffices); v0.2.x clients are
  unaffected. A clock that ran *ahead* and was corrected is recovered from at once by v0.4.0
  and later clients (§5.6 step 5 exception); v0.3.x clients wait until the future time arrives.
- A 421 from a `-node-api-mesh-only` coordinator (only possible for clients that do not send
  the mesh SNI, i.e. v0.2.x) is retried with the error backoff forever.
- A 428 is handled inside one sync: the v0.5.12 control client repeats the request with the
  full report at once (`client/control/control.go:306-322`).
- A 429 `replaced by a newer sync` can only reach a client that had two syncs open; the
  v0.5.12 client cancels its outstanding request before it sends the next.

### 6.2 Persistence and restart

- After applying a verified map the client persists the `SignedNetMap` as received (not the
  decoded map; it may name ML-KEM keys by hash) and, beside it, the ML-KEM keys it keeps
  (`client/daemon/sync.go:340-349`; layout in 12).
- When the tunnel comes up, the client re-verifies the persisted map against the pinned
  key, completes its ML-KEM keys from the stored ones, and applies it immediately, before
  contacting the coordinator; its version becomes the first `known_version` and its `issued`
  the floor for §5.6 step 5 (`client/daemon/daemon.go:554-585`, `client/daemon/wiring.go:230-231`).
  (This path does not re-check `self.node_id`.) **Changed in v0.5.7/v0.5.8:** a stored map
  whose lease has expired, or (v0.5.8) one that names a key by hash that is not stored with it,
  is applied in its **closed form** (§6.3) instead of being ignored: the node has its address,
  mesh ranges and DNS setup but no peers, and its first sync names version 0, which the
  coordinator answers with every key.

### 6.3 Lease enforcement (fail closed)

- `lease_expires` = `issued` + `NetMapLeaseValid` (24 h) (`core/api/api.go:49`,
  `server/coord/netmap.go:139`).
- A client MUST NOT configure peers, relays or tickets from a map whose `lease_expires` is
  not in the future at apply time, and MUST remove all peers once the lease of the applied
  map passes (`client/daemon/apply.go:195-225,241-248`).
- **Both clocks (v0.5.8).** The v0.5.12 client ends a lease when the wall clock reaches
  `lease_expires` **or** when as much time as the lease had left when the map arrived has
  elapsed since then (the larger of what the monotonic and the wall clock say,
  `core/wireguard/noise.go:54-64`), whichever is first: a wall clock set back no longer keeps a
  lapsed lease (and with it peers the coordinator may have revoked) alive. A client SHOULD do
  the same.
- The v0.5.12 client acts at the instant the lease ends (a timer; and at once after a wake
  from sleep or a network change; v0.5.7 and earlier: a check every 30 s)
  (`client/daemon/maintain.go:45-77,132-136`, `client/daemon/netwatch.go:167-170`). It then
  applies the **closed form** of the held map (`closedMap`, `client/daemon/daemon.go:739-751`):
  `{self, lease_expires, mesh_domain, search_domains, dns_upstreams, mesh_ranges}` of the old
  map and nothing else (version 0, zero `issued`, no peers, no inbound rules, no records, no
  relays, no tickets). Consequences that are part of the observable contract:
  - the next poll sends `known_version: 0`, so any reachable coordinator answers with a
    fresh map immediately (after the currently outstanding poll returns, ≤ 55 s);
  - the inbound filter becomes empty (nothing new admitted);
  - **changed in v0.5.7:** mesh addresses stay routed to the tunnel (`mesh_ranges`), where
    they are dropped, and mesh names stop resolving instead of answering from the last map or
    falling through to the system's resolvers; nothing leaves in clear by another route
    (04 §11 and §12.6). The same holds for the 401 path, which applies
    the closed form with `lease_expires` = now. (Until v0.5.6 the replacement map was
    `{self, lease_expires}` only, and mesh DNS kept answering from the last map's records.)

### 6.4 Timeouts (v0.5.12 client)

| Call | Timeout | Source |
|---|---|---|
| any JSON request: total (`http.Client.Timeout`) | 75 s (`DefaultLongPoll` + 20 s) | `client/control/control.go:138` |
| response headers (`ResponseHeaderTimeout`) | 70 s (`DefaultLongPoll` + 15 s) | `client/control/control.go:136` |
| TCP connect / TLS handshake | 30 s / 15 s (v0.5.8) | `client/control/control.go:132-135` |
| idle keep-alive connection | 90 s | `client/control/control.go:134` |
| TCP keep-alive | after 60 s idle, every 60 s, 3 probes (v0.5.8; Go default 15 s before) | `client/control/control.go:38,132-133` |
| HTTP/2 health check | a ping when nothing arrived for 60 s; connection closed without an answer in 10 s (v0.5.8) | `client/control/control.go:46-47,137` |
| `enroll/start` | 15 s | `client/daemon/daemon.go:1043` |
| `enroll/poll` | until `expires_at` of the enrollment, every `interval` s (min 1) | `client/daemon/daemon.go:1124-1125` |
| `service-cert`, `ssh-cert`, `ssh-host-cert` | 20 s | `client/daemon/daemon.go:1461,1512,1527` |
| `gate` | 20 s for a plain fetch; 75 s for a long-poll (v0.5.8) | `client/daemon/gate.go:18-22` |
| `renew` | 45 s (v0.5.8) | `client/daemon/sync.go:44,404` |
| `sync` | no extra deadline (75 s total) | — |
| `release` | 5 min context, capped by the 75 s client timeout | `client/daemon/update.go:77` |
| release file download | the caller's context (5 min from the daemon), **not** the 75 s timeout (v0.5.8; before, a slow download failed at 75 s); 30 min if the context has no deadline | `client/control/control.go:59-61,474-499` |

A coordinator MUST answer a sync within 70 s of receiving the request headers (55 s
long-poll plus build time). The relay's coordinator client uses the same 75 s / 70 s / 90 s
timeouts and a 30 s connect timeout (`relay/coordclient/coordclient.go:106-115`).

### 6.5 Early re-poll

The client cancels the outstanding sync request and immediately sends a new one (a "resync",
`client/daemon/sync.go:201,212-224,237`) when:

- the local managed-sshd port changes (`client/daemon/daemon.go:941-945`);
- (v0.5.8) the machine woke from sleep or its addresses changed: the control client is also
  replaced, so the new sync goes over a new connection and carries a full report
  (`client/daemon/netwatch.go:152-164`);
- (v0.5.8) a certificate renewal starts: the sync under way is ended and the next one waits
  for the renewal to finish (`client/daemon/sync.go:386-403`).

The coordinator sees a closed connection (or a newer sync from the same node, §5.4) and must
simply drop the waiting request.

---

## 7. `POST /api/v1/node/renew`

Issues a fresh node identity certificate for the **same identity key** (the public key of
the presented leaf), with the node's *current* owner, tranche and FQDN.

Request: any body; the coordinator does not read it. The v0.5.12 client sends `{}`
(`api.RenewRequest`, `core/api/api.go:578`).

Processing (`server/coord/renew.go:296-432`; rewritten in v0.5.8, see §2.3):

1. `renewAuth`: §2.3 with **renew-only certificates accepted** (strict **not** required: this
   is how a transferred, demoted or renamed node moves into its new identity, and how a node
   with an expired or superseded certificate gets back in), then the per-node renewal rate
   limit (§3.1: burst 3, one per hour) → **429** `too many requests; try again in <n>s`.
2. **A renewal asked again gets the same answer (v0.5.8).** The coordinator keeps, per node,
   the last renewal it answered: the serial it was asked with (`from`), the serial and chain it
   issued (table `renewal`, 13 §13.2.19). If the node is active, the presented
   serial equals `from`, the issued certificate is still the node's `node_cert_serial`, is
   unexpired and not retired, and still names the node as recorded (owner, tranche, single DNS
   SAN = current FQDN), the coordinator answers **200** with that same `CertResponse`, without
   a commit (`server/coord/renew.go:270-294,318-326`). A coordinator MUST NOT issue a second,
   different certificate for a renewal repeated with the same certificate while the first is
   still current: the node could save the one that is then neither current nor previous. The
   same check is repeated inside the transaction of step 4, so two renewals that cross each
   other get one certificate.
3. **Renewal only when due** (v0.3.x): let `fqdn` be the node's current FQDN
   (`""` if the node or its tranche is missing) and `due = leaf.NotAfter − 3.5 days` (half of
   the 7-day `LeafLifetime`). If the caller is strict **and** the presented leaf has exactly one
   DNS SAN equal to `fqdn` **and** (v0.5.8) the presented certificate is the node's current one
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
      FQDN (a renamed node; v0.4.1), retire what was issued for the old identity or name:
      **every** unexpired node certificate on record (current, previous and any other;
      v0.5.8, before: the current one only) and every unexpired service certificate move to
      `revoked_certs` (13 §13.2.8), so they appear in `revoked_serials` until they expire
      (`server/coord/renew.go:373-381`, `core/model/model.go:451-464`). After a rename, those
      certificates name an FQDN that another node may later take. (Since v0.5.8 the admin
      command that transfers, demotes or renames already does this at the time of the change;
      this covers any other path.)
   8. if 12 (`maxNodeCerts`) unexpired node certificates are on record → **403**
      `{"error":"the node already holds 12 unexpired node certificates"}`;
   9. issue a node certificate: subject from `(node id, owner id, tranche id)` and the
      current FQDN `<node>.<tranche>.<mesh_domain>`; key = the presented leaf's public key;
      issued by the tranche's current intermediate; validity `now − 5 min` to
      `min(now + 7 days, intermediate NotAfter)` (`server/ca/ca.go:68-69,454-471`; profile in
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
       the map version (§5.5); since v0.5.7 nodes whose map content is unchanged are not sent a
       new map for it (§5.4).

**The presented certificate stays usable (v0.5.8).** Unlike v0.5.7 and earlier, where step 11
retired the presented certificate at once (further requests with it got 401), it keeps
authenticating every call until the new certificate is first used and one minute longer, or
until it expires (§2.3 step 5). So a renewal whose answer is lost, or a request sent with the
old certificate just as the new one is issued, no longer locks the node out.

A plain renewal (strict, same name) does **not** put the superseded certificate into
`revoked_certs`: it stays valid for peers, relays and zeropoint until it expires. This is
deliberate: it has the same key, identity and name as the new one, so revoking it would protect
nothing and would make relays drop the node's registrations on every renewal.

Response 200 `CertResponse` (`core/api/api.go:558-562`):

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `cert_chain` | [][]byte | array of base64 DER | `[leaf, intermediate]` |
| `not_after` | time | RFC 3339 | the leaf's NotAfter |

All errors in step 4 are 403 (not 404/500).

### 7.1 Client renewal timing (`client/daemon/maintain.go:12-169`, `client/daemon/sync.go:374-462`)

- A client MUST renew before its leaf expires, and SHOULD NOT ask while more than half of
  the leaf's lifetime remains unless its identity or name changed or it was told to (409).
  v0.5.12 renews when less than **3 days** remain, or at half the leaf's lifetime if that is
  shorter than 6 days (v0.5.8; a leaf capped by its intermediate); with the 7-day lifetime that
  is about 4 days after issue, after the coordinator's 3.5-day "due" point. It acts at that
  instant (a timer, re-evaluated after a wake from sleep; v0.5.7 and earlier: a check every
  30 s).
- A failed scheduled renewal is retried after **1 minute, doubling to 1 hour** (v0.5.8;
  `renewRetryMin`, `renewRetryMax`; v0.5.7 and earlier: every 30 s for as long as it failed).
  The backoff is reset by a wake from sleep or a network change.
- **Since v0.4.1:** the client also renews at once when its map's `self.fqdn` is
  non-empty and not among the leaf's DNS SANs (the node was renamed)
  (`client/daemon/maintain.go:159-164`). If the renewed certificate still does not carry that
  name, the v0.5.12 client records `the renewed certificate doesn't name this node as the
  network map does` and applies the retry backoff instead of renewing in a loop.
- A client MUST renew on a 409 from **any** node call and then repeat the call (§2.3). The
  v0.5.12 client does so for `sync` (§6.1) and for `service-cert`, `ssh-cert`, `ssh-host-cert`,
  `gate` and `release` (`client/daemon/sync.go:464-492`); it repeats the call only if the
  renewal produced a new control client. A call answered 401 by a control client that has been
  replaced meanwhile is repeated once with the new one.
- **One renewal at a time (v0.5.8).** The scheduled renewal and the 409-triggered one are
  serialized; a caller that waited for another's renewal does not renew again. While a renewal
  is under way the outstanding sync is cancelled and the next one waits (§6.5): against a
  coordinator from before v0.5.8, a sync sent with the certificate being replaced arrives
  after it was retired and gets 401. A third-party client that must work with v0.5.7 or earlier
  coordinators MUST NOT run two renewals at once and SHOULD NOT have other calls in flight
  with the old certificate while it renews.
- The renewal call has a 45 s deadline. On success the v0.5.12 client checks that `cert_chain`
  is non-empty, that `cert_chain[0]` parses, that its public key equals the node's identity key
  (else `renewal returned a certificate for another key`, nothing stored) and (v0.5.8) that it
  has not already expired (else `renewal returned a certificate that expired on <time>`). It
  then MUST: replace its stored chain with `cert_chain`, set its stored FQDN to the leaf's first
  DNS SAN (it changes on demotion or rename), **persist state before the first use of the new
  certificate** (its first use is what retires the old one on the coordinator, §2.3 step 5; a
  process that ended between the two would otherwise restart with a certificate that no longer
  works), and use the new chain for all subsequent connections (v0.5.12 builds a new pinned
  HTTP client). If the state cannot be saved, v0.5.12 uses the new certificate anyway, logs
  the failure and retries the save every minute. **Since v0.5.0** it then makes every relay
  register again over a new connection before the old one closes (07 §11.2), so relays dropping
  registrations made with a just-retired certificate don't interrupt relayed traffic.
- The relay daemon's renewal (hourly check, same 3-day threshold, also on a 409 from relay sync)
  is in 08 §4.6 and §9. Since v0.5.7 the relay opens new connections to the coordinator after
  renewing (`relay/coordclient/coordclient.go:45-57`; v0.5.6 and earlier kept the pooled
  connection with the retired certificate and got 401 until restarted, 08 §4.6).

**Interop note (mixed versions):**

- All upstream clients and relays use the same 3-day threshold, so the "not due" 429 does not
  affect them in normal operation. A client that renews earlier (e.g. on every start) gets 429
  until 3.5 days before expiry and must keep using its current certificate.
- **Renamed, transferred or demoted nodes.** A v0.5.8 or later coordinator answers every call
  of such a node but `renew` with 409 from the moment of the change (its certificates are
  retired at once), so every client version since v0.2 renews promptly. Against a v0.5.7 or
  earlier coordinator a renamed node is never told to renew: v0.4.1 and later clients renew
  within 30 s because their SAN no longer matches the map's `self.fqdn`, earlier clients keep
  the old SAN until their scheduled renewal.
- **v0.5.7 or earlier coordinator, v0.5.8 or later client.** The old coordinator accepts only
  the certificate issued last, on every call including renewal, refuses expired certificates
  in the handshake, and issues a new certificate for every renewal request. The client-side
  rules above (one renewal at a time, no sync during a renewal, save before use) are what keeps
  a node from locking itself out there; a renewal whose answer is lost still does.
- **v0.5.8 or later coordinator, v0.5.7 or earlier client.** Works unchanged; such a client
  stops syncing at the first 401 until its daemon is restarted, but the cases that produced
  that 401 (above) no longer do.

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

**Changed in v0.5.8.** A node whose leaf expired at most 30 days ago can still renew with it
(it is renew-only: every other call gets 409, which makes the client renew), provided the
certificate is the node's current or previous one and the node still exists and is active; a
node that was switched off for a week comes back by itself. After 30 days the handshake fails
(§2.2) and the node must be re-enrolled (02). For 7 days after `hyperspace restore`, a node
holding a certificate issued after the backup was taken renews with it and is taken back
(adoption, §2.3 step 3; 13). Against a v0.5.7 or earlier coordinator every expired leaf fails
the handshake and the node must be re-enrolled.

A node whose `key_expires_at` passed (90 days for exposed tranches, 180 days otherwise,
`server/coord/netmap.go:469-476`) is not active: it receives quarantined maps and 403 on renewal
until an admin re-authorizes it (`hyperspace node reauthorize`, v0.5.8; 13). The v0.5.12 client
warns from 30 days before that date (12).

---

## 8. `POST /api/v1/node/service-cert`

Issues a TLS server certificate for `<name>.<node fqdn>` to the calling node only.

Request `ServiceCertRequest` (`core/api/api.go:552-556`):

| JSON | Type | Encoding | Required | Meaning |
|---|---|---|---|---|
| `name` | string | — | yes | one DNS label: 1–63 chars of `a-z`, `0-9`, inner `-`; not reserved (`core/validate/validate.go:48-63`) |
| `public_key` | bytes | base64 of PKIX (SubjectPublicKeyInfo) DER | yes | the service's public key (the v0.5.12 client generates ECDSA P-256) |

Processing (`server/coord/nodeapi.go:485-537`): 409 for a renew-only certificate (§2.3); 429
from the per-node rate limit (§3.1: burst 10, one per 5 min); 409 if not strict
(`node identity changed; renew first`); 400 `malformed request`; 400 with the label error for a bad `name`; 400 `bad public key` if the DER
does not parse; then, in one store transaction (audit action `node.service-cert`, actor
`{user: owner id, host: "node:<node id>"}`): 403 `node is not active`; 403
`relays get no service certificates`; expired entries are dropped from the node's
`node_certs`, `service_certs` and `revoked_certs`; 403 `the node already holds 64 unexpired service
certificates` if 64 (`maxServiceCerts`) remain; on an issuance or store failure, 403 with the
generic `the coordinator could not complete this request; try again later` (v0.5.11; until
v0.5.10 the CA's or the store's own message).
The certificate is issued by the node's tranche intermediate for DNS name
`<name>.<node>.<tranche>.<mesh_domain>`, EKU `serverAuth` only, validity `now − 5 min` to
`min(now + 7 days, intermediate NotAfter)` (`server/ca/ca.go:509-523`).

**Changed in v0.3.x:** issuance is recorded: `{serial, not_after}` is appended to the node's
`service_certs` (13 §13.2.8) and committed. Consequences: the commit raises the map version (every
long-poll wakes, §5.5, but since v0.5.7 no node is sent a map for it unless its content
changed, §5.4); while the node is not active, or after a transfer, demotion or rename, the
serial is listed in `revoked_serials` (maps, gate configs, relay syncs) until it expires, and
zeropoint refuses an upstream presenting it (11). v0.2.x issued without a commit and the
certificate could not be revoked.

Response 200: `CertResponse` (§7). The v0.5.12 client checks that the chain is non-empty, that
the leaf parses, has a DNS SAN and carries the key it generated (else `coordinator returned a
certificate for another name or key`) (`client/daemon/daemon.go:1449-1487`). No renewal is
performed by the daemon; callers re-run `subspace cert` (12).

---

## 9. Backward compatibility and mixed versions

- The coordinator never requires any `SyncRequest` field: absent ports are 0, absent
  lists empty, absent `ssh_host_legacy` false, absent `caps` none. A peer that has not synced
  since the coordinator process started has no live state; it still appears in maps but without
  `endpoints`, with `pq_port` 0 and no `client_version` (04 §7.4). What PQ exchange a client
  uses toward such a peer is in 06 §7.2 (the v1 exchange was removed in v0.5.5).
- A client tolerates maps from a coordinator that does not send `self.public_addr` (v0.1.0):
  see 04 §12.4.
- **Fields and statuses added since v0.5.0** (all optional; every one is ignored by, or never
  sent to, a peer that does not know it):

  | Since | Where | Addition |
  |---|---|---|
  | v0.5.6 | `relay/sync` | per-node rate limit (429) |
  | v0.5.7 | every node endpoint | per-node rate limit (429); `sync`: 429 `replaced by a newer sync from this node` |
  | v0.5.7 | `sync` response | maps are sent only when their content changed or their lease is half over |
  | v0.5.8 | `sync` request | `caps`, `report_hash`, `need_kem`, `instance` |
  | v0.5.8 | `sync` response | header `Subspace-Sync-Caps`; status 428 (only to by-hash requests) |
  | v0.5.8 | every node endpoint but `renew` | 409 `this node certificate is expired or superseded; renew the node certificate` |
  | v0.5.8 | `gate` request/response | `GateConfigRequest` (`known_version`, `lease_expires`); 204; 429 `replaced by a newer poll from this node`; 400 |
  | v0.5.8 | release files | `Content-Encoding: gzip` when accepted |
  | v0.5.8 | `enroll/start` | 403 for a foreign `Origin`; 503 with `Retry-After` |
  | v0.5.8 | transport | TLS 1.3 only; connection limits; 15 s body deadline |
  | v0.5.11 | transport | node, anonymous and pending connection pools; anonymous connections expire (15 s idle, first idle moment after 60 s, 5 min) and may be displaced (§2.1) |
  | v0.5.11 | `enroll/start` | tiered start limit per address, /56 and /48 (or /24); 409 for a replayed signature; more 503 causes (02) |
  | v0.5.11 | `sync` request | `pq_port`, `ssh_port` and reported addresses filtered; `ssh_host_legacy` no longer kept; `instance`/`client_version` changes and per-owner changes paced (§3.1, §5.3) |
  | v0.5.11 | `sync`, `enroll/poll`, `service-cert` | generic text for store and CA failures (§5.4, §8) |
  | v0.5.12 | `sync` request | `ssh_port` 822 kept (§5.3) |

  New map, relay-sync and gate-config fields are in 04, 08 and 11.
- **v0.5.0–v0.5.7 client, v0.5.12 coordinator.** Works. The client lists no capabilities, so
  it gets every ML-KEM key in full and always sends its full report. It reads at most 4 MiB of
  a map (§3). It never sees 428. A 409 on a call other than `sync` (possible only with a
  renew-only certificate) is shown as an error by clients before v0.5.8; their next sync gets
  the same 409 and renews.
- **v0.5.12 client, v0.5.0–v0.5.7 coordinator.** Works after enrollment (for enrollment, a
  v0.5.7 or later client refuses a coordinator that sends no fingerprint, 02). No
  `Subspace-Sync-Caps` header arrives, so the client never sends `report_hash`; the coordinator
  ignores `caps` and sends keys in full. `gate` is answered at once every time; the caller then
  paces itself (11). Certificate handling is the old one (§7.1 interop note).
- **Coordinator first.** v0.2.x clients and relays work with a v0.5.12 coordinator (unless
  `-node-api-mesh-only` is on, §2.1). v0.3.0 and later clients and relays need a v0.3.x or later
  coordinator for everything after enrollment (mesh TLS, §2.1). The v0.1.x sources were not
  examined (Open question 1).
- A v0.5.12 coordinator stores `client_version`, `datapath` and `instance` only when
  well-formed (§5.3); odd values from third-party clients become `""` (peers then treat the
  version as unknown, 06). Since v0.5.11 it also drops a `pq_port` that is neither
  `wg_port + 1` nor ≥ 1024 (and ≠ `wg_port`), and an `ssh_port` other than 22, 822 (kept from
  v0.5.12; a v0.5.11 coordinator drops it too) or ≥ 1024: a third-party client SHOULD put its PQ
  port at `wg_port + 1` and run any managed sshd on 22 or an unprivileged port (822 only as a
  fallback, and published only by v0.5.12 or later coordinators), or peers won't be told of
  them.
- **Clients and the connection pools (v0.5.11).** Every upstream client presents its node
  certificate on every pinned connection and so lands in the node pool. A client that sends
  node API calls without a certificate on some connections (none should: they would fail
  `nodeAuth`), or anonymous calls on long-lived connections, sees those connections closed
  after 15 s idle or at the latest after 5 min, and MUST reconnect.
- **Rolling a coordinator back.** A client that was sent keys by hash and then meets an older
  coordinator still works: the older coordinator sends every key in full. A v0.5.8 or later
  coordinator meeting a client that was put back to a build from before v0.5.8 sends it a full
  map at once (§5.1.3).

---

## 10. Open questions

1. The exact request/response differences of the live v0.1.0 coordinator and v0.1.x
   clients are not derivable from the v0.5.12 snapshot.
2. (Resolved in v0.4.0.) `revoked_serials` now also lists a **deleted** node's unexpired
   certificates (node and service), kept in `retiredcerts` until they expire (01 §7,
   13 §13.2.15); v0.3.x coordinators left them out.
3. Which public-key algorithms `service-cert` accepts beyond what `x509.ParsePKIXPublicKey`
   parses and the CA can sign is not pinned down here (see 01).
4. The renewal "due" rule (§7 step 3) uses `ca.LeafLifetime / 2` relative to the presented
   leaf's NotAfter. A leaf that was capped by its intermediate's expiry (shorter than 7 days) is
   therefore "due" earlier than half its actual lifetime; the v0.5.12 client's own rule (§7.1)
   uses half the leaf's actual lifetime, so for such a leaf it asks after the coordinator's
   "due" point and is not refused.

## 11. Docs vs code

- docs/spec.md §3 "Lifecycle" says suspending a user denylists their node and service
  certificates. v0.5.12 does this through `revoked_serials` (every unexpired node and service
  certificate of every inactive node, plus certificates retired by transfer, demotion or
  rename): zeropoint refuses such upstream certificates, relays refuse such registrations, and
  nodes refuse relays presenting them. Deleted nodes are covered since v0.4.0 (Open question 2).
- docs/spec.md §3 says clients that miss an update fail closed once their lease expires;
  v0.5.12 does so, and since v0.5.7 the coordinator refreshes leases at half time (§5.5).
- docs/spec.md §5 describes the mesh TLS name and `-node-api-mesh-only` as implemented (§2.1).
  It says the mesh certificate is "renewed automatically"; v0.5.12 re-issues it when a third of
  its 30-day lifetime is left, and on every restart.
- docs/spec.md §10 ("v0.5.8: what the round-4 fixes changed") matches the code for node
  certificates, sync capabilities, pacing and the client loop as specified here. Two details it
  does not state: the report digest is computed over Go's re-encoding of the parsed request
  (§5.1.2), and a certificate retired by rename, transfer or demotion gets 409 (not 401) on
  every call but `renew` even when it is the current one (§2.3). It says "for 5 s after a
  start, nodes that hold a map are not sent one"; in the code the hold applies to requests with
  a non-zero `known_version`, whatever the node actually holds (§5.4).
- docs/spec.md (v0.5.11, "Listeners") describes the three connection pools as implemented
  (§2.1); it calls the node pool's connections those whose handshake "showed a node certificate
  that verifies": the listener itself only checks that a certificate was presented, the TLS
  handshake having refused one that does not verify (§2.2).
- docs/spec.md §10 (v0.5.11) describes the report filtering, the identity and owner budgets and
  the generic error text as implemented (§3.1, §5.3, §5.4).
- docs/spec.md §10 says leases end "when the time it had left on arrival has passed on the
  monotonic clock"; the code uses the larger of the monotonic and the wall-clock difference
  (§6.3), which also counts time asleep.
