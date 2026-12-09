<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 03 — Node API (`/api/v1/...`)

Release: **v0.5.8** (snapshot commit f90ed2f). Copyright (c) 2026, Mirae Research.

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
  (plain `json.Unmarshal`, no `DisallowUnknownFields`) (`server/coord/nodeapi.go:68-90`,
  `client/control/control.go:196,203`). Implementations MUST ignore unknown fields so that
  later releases can add fields.
- Identifiers: node, user and tranche ids are 26-character lowercase RFC 4648 base32
  strings without padding (16 random bytes) (`server/db/db.go:270-276`). Clients MUST
  treat them as opaque strings.
- Placeholder names: `control_host`, `mesh_domain`, `gate_domain`, `relay_domain` as in
  [00-overview.md](00-overview.md).

---

## 2. Transport

### 2.1 TLS and the coordinator's mesh TLS identity

The node API is served on the same HTTPS listener as the web UI, at `https://control_host/`
(default port 443), under **two server certificates chosen by TLS SNI**
(`server/cmd/hyperspace/main.go:350-423`, `server/cmd/hyperspace/listen.go:51-56`,
`server/coord/meshtls.go`, `core/api/coordtls.go`):

| SNI | Certificate | Used by |
|---|---|---|
| `hyperspace.<mesh_domain>` (case-insensitive; `api.CoordinatorServerName`) | the **mesh TLS certificate**, issued by the mesh root | enrolled v0.3.x nodes and relays |
| anything else (normally `control_host`) | the publicly trusted certificate for `control_host` (ACME or operator-supplied; 01-pki.md) | browsers, enrollment (02 §3.1), v0.2.x nodes and relays |

Coordinator requirements:

- The coordinator MUST offer TLS 1.3 and ALPN `h2` and `http/1.1`
  (`publicTLS`, `server/cmd/hyperspace/listen.go:51-56`). **Changed in v0.5.8:** v0.5.8 offers
  **TLS 1.3 only** (up to v0.5.7: 1.2 or later), because under TLS 1.2 the client certificate,
  which names the node, its owner and its tranche, travels in clear. Every subspace client and
  relay since v0.1 negotiates 1.3, so this refuses none of them; a third-party client MUST
  support TLS 1.3.
- It MUST answer a ClientHello whose SNI is `hyperspace.<mesh_domain>` with a certificate that
  chains to the mesh root and has DNS SAN `hyperspace.<mesh_domain>` and EKU `serverAuth`. v0.5.8
  issues it directly from the root (chain sent: `[leaf]` only; the root is the client's anchor):
  ECDSA P-256 key generated in memory and never stored, subject `CN=<name>, O=subspace`,
  KeyUsage digitalSignature, validity `now − 5 min` to `min(now + 30 days, root NotAfter)`
  (`server/ca/ca.go:461-488`). It is issued before the listener opens (`hyperspace serve`
  refuses to start if that fails) and re-issued by the hourly maintenance job when 10 days
  (a third of its lifetime) or less remain (`server/coord/meshtls.go:33-55`); a restart
  always issues a new one (13 §13.8).
- The mesh name is `"hyperspace." + mesh_domain` (any trailing dot of `mesh_domain` removed).
  `hyperspace` is a reserved label, so no node, tranche or service can take that name.
- Both names reach the same handlers; client-certificate rules (§2.2) are identical.
- **`hyperspace serve -node-api-mesh-only`** (default off): every request whose path starts with
  `/api/v1/node/` or equals `/api/v1/relay/sync` and that did not arrive with the mesh SNI is
  answered **421 Misdirected Request**, `Content-Type: application/json`, body
  `{"error":"the node API is served only under the mesh certificate (hyperspace.<mesh_domain>); update this client"}`,
  before any other processing (`server/coord/meshtls.go:89-109`). Enrollment and
  `GET /api/v1/root.pem` are never restricted. The flag is meant to be turned on once every node
  and relay runs v0.3.x.

Client requirements:

- **Enrolled** (all endpoints except enrollment and `root.pem`): a node or relay MUST dial
  `control_host` (the `server` URL it enrolled with), send SNI `hyperspace.<mesh_domain>`, and
  verify the server certificate **only** against the mesh root it pinned at enrollment (02 §4.3)
  — never against the system roots or the `--ca` file. `mesh_domain` is taken from the pinned
  root's single permitted DNS name constraint; a root without exactly one fails with
  `api: pinned root is not a subspace root CA (no single permitted mesh domain)`
  (`core/api/coordtls.go:33-67`, `client/control/control.go:114-125`,
  `relay/coordclient/coordclient.go:84-96`). TLS MinVersion **1.3 since v0.5.8** (1.2 up to
  v0.5.7; `core/api/coordtls.go:63-66`), `ForceAttemptHTTP2: true`
  (`client/control/control.go:134`). The enrollment client (below) also requires TLS 1.3 since
  v0.5.8 (`client/control/control.go:95-96`).
- **Enrollment** and `root.pem`: as 02 §3.1 (system roots plus optional `--ca`, SNI
  `control_host`; `client/control/control.go:95-111`).
- **Map authenticity does not rest on TLS.** Every network map is signed with the coordinator's
  Ed25519 identity key that the node pinned at enrollment (§5.6). The control host's name may
  change without re-enrollment as long as the old URL still reaches the coordinator; its public
  TLS certificate no longer matters to enrolled v0.3.x nodes.

**Interop note (mixed versions):**

- v0.2.x nodes and relays send SNI `control_host` and verify the public certificate, so a
  v0.5.8 coordinator serves them unchanged — unless `-node-api-mesh-only` is set, in which case
  every sync, renewal, certificate, gate, release and relay call of theirs gets 421 (the
  v0.2.x client treats it as an ordinary error and backs off forever; §6.1).
- A v0.5.8 node or relay (like every one since v0.3.x) **cannot use a v0.2.x coordinator's node API**: that coordinator has no
  mesh certificate and answers the mesh SNI with its public certificate, which does not chain to
  the pinned mesh root, so every handshake fails. Upgrade the coordinator before any client or
  relay.

### 2.2 Client certificates (mTLS)

- **Changed in v0.5.8.** The coordinator's TLS config requests a client certificate with the
  **mesh root CA** as the only client CA, accepts connections without one (browsers,
  enrollment), and verifies a presented chain itself in the handshake
  (`TLSClientAuth`, `verifyNodeChain`, `server/coord/renew.go:65-107`): the server sends a
  CertificateRequest listing the root's subject; a presented chain MUST verify against the root
  (with EKU `clientAuth` and the node identity of §2.3 step 2) either at the current time or,
  for a leaf whose NotAfter passed **no more than 30 days** ago (`model.RenewGrace`,
  `core/model/model.go:399-402`), as of one second before that NotAfter. Anything else fails the
  handshake. Up to v0.5.7 the mode was Go's "verify if given" (`VerifyClientCertIfGiven`),
  which refused every expired leaf in the handshake.
- A node MUST present its node identity certificate chain `[leaf, tranche intermediate]`
  (exactly the `cert_chain` it received from enrollment or renewal) with its ECDSA P-256
  identity key (`newClientLocked`, `client/daemon/sync.go:76-96`). The intermediate MUST be
  sent; the server only holds the root. The same client certificate is presented under either
  SNI (§2.1).
- **Interop note:** a presented certificate that is not yet valid, not chained to the root,
  lacks the `clientAuth` EKU, or expired **more than 30 days** ago makes the **handshake fail**
  (TLS alert, no HTTP response) rather than produce a 401. A client whose leaf has been expired
  for longer than that can therefore not renew; it must re-enroll (§7.3). A leaf expired for
  30 days or less gets through the handshake and is good for `renew` only (§2.3, §7). With a
  v0.5.7 coordinator every expired leaf fails the handshake.
- Enrollment endpoints and `GET /api/v1/root.pem` are called *without* a client
  certificate (the v0.5.8 client uses a separate, unpinned `control.Client` with no certificate
  for enrollment, `client/daemon/daemon.go:1008`).

### 2.3 Node authentication (`nodeAuth`, `renewAuth`)

Every endpoint marked "node" in §4 runs this check before its handler
(`authNode`, `server/coord/renew.go:184-236`; registered at `server/coord/nodeapi.go:30-46`).
`POST /api/v1/node/renew` runs the same check as `renewAuth`, which differs only in step 4.
The coordinator MUST implement it as follows (**changed in v0.5.8**, finding #93; up to v0.5.7
exactly one certificate per node was accepted, see the interop note below):

1. If the request carries no peer certificate → **401** `{"error":"node certificate required"}`.
2. Verify `PeerCertificates[0]` against the root pool with `PeerCertificates[1:]` as
   intermediates, at the coordinator's current time, requiring EKU `clientAuth`; then parse
   the node identity from the subject (Organization exactly `["subspace node"]`,
   `serialNumber` = node id, OU `owner=<user id>`, OU `tranche=<tranche id>`; all three
   non-empty) (`server/ca/ca.go:534-548`, `core/api/api.go:573-589`). If that fails and the
   leaf's NotAfter is past by at most 30 days, verify the chain again as of one second before
   that NotAfter; a success marks the certificate **expired** (`server/coord/renew.go:91-107`).
   On failure → **401** `{"error":"node certificate not valid"}`. (With v0.5.8's TLS
   configuration the handshake has already refused what fails here, §2.2.)
3. Look the node up by the subject's node id; if it does not exist → **401**
   `{"error":"node certificate revoked or node deleted"}`. Otherwise judge the certificate's
   *standing* against the node's record (`standing`, `server/coord/renew.go:129-156`). Let
   `serial` be the leaf serial rendered as lowercase hex without leading zeros (Go
   `big.Int.Text(16)`), and *retired* mean `serial` is in the node's `revoked_certs`
   (certificates retired by a transfer, demotion or rename, 13 §13.2.8):

   | The leaf is | and | standing |
   |---|---|---|
   | the node's current certificate (`node_cert_serial`) | not expired, not retired | **current** |
   | the node's current certificate | expired or retired | renew only |
   | the certificate the node's last renewal was asked with (`prev_cert_serial`) | not expired, not retired, and the coordinator's time is before `prev_cert_until` | **current** |
   | the certificate the node's last renewal was asked with | otherwise (kept until 30 days after it expired) | renew only |
   | any other unexpired certificate issued to the node that is on record (`node_certs`) | not expired | renew only |
   | a certificate the record does not know | the store was restored from a backup at most 7 days ago, the leaf's NotAfter is later than the recorded `node_cert_not_after`, and it names the node's current owner, tranche and FQDN (single DNS SAN) | renew only (*adopted* on renewal, §7) |
   | anything else | | refused |

   Refused → **401** `{"error":"node certificate revoked or node deleted"}`.
4. *Renew only* → **409** `{"error":"this node certificate is expired or superseded; renew the node certificate"}`
   on every endpoint except `renew`, which proceeds (§7). A client MUST answer this 409 by
   renewing and then repeating the call (§6.1); clients since v0.2 renew on a 409 from sync.
5. Otherwise the caller is authenticated. Compute **strict** := the stored node's
   `owner_user_id` equals the certificate's `owner=` **and** its `tranche_id` equals the
   certificate's `tranche=`. Since every transfer and demotion retires the node's certificates
   (step 3), a non-strict caller normally reaches only `renew`; the per-endpoint 409 for a
   non-strict caller (§5.3 step 1 and the others) remains.
6. *First use of a renewed certificate.* When the leaf is the current certificate, the node
   has a previous one and `prev_cert_until` is more than one minute away, the coordinator
   commits `prev_cert_until := now + 1 min` (audit action `node.renew.used`) before the
   handler runs (`renewalUsed`, `server/coord/renew.go:244-268`): from then on the previous
   certificate is good for renewing only. A failed commit is logged and the call proceeds.

`prev_cert_until` is set by the renewal (§7 step 4.10): to the old leaf's NotAfter after a plain
renewal, so the old certificate keeps authenticating every call until the node first uses the
new one (and one minute more, for requests already on their way), or to the zero time when the
old certificate was expired, retired, or named another owner, tranche or FQDN.

`nodeAuth` does **not** look at node status, owner status or key expiry. Those are
checked per endpoint (§4). The per-node rate limits of §3.1 run right after `nodeAuth`, before
any of the endpoint's own checks and before the request body is read; every node endpoint has
one since v0.5.7 (`server/coord/nodeapi.go:37-45,151-157`). A 401 or a renew-only 409 from
`nodeAuth` takes no token.

**Interop note (v0.5.7 and earlier coordinators):** they accept only the node's current
certificate, unexpired; every other certificate of the node, also the one a renewal was just
asked with, gets 401, and an expired one fails the handshake (§2.2). A renewal whose answer was
lost, a request sent with the old certificate while the renewal committed, a node switched off
past its certificate's end, and a coordinator restored from a backup older than the node's
certificate each locked the node out until it was deleted and re-enrolled. A v0.5.8 client
avoids the race on its side (it sends no sync while a renewal is in flight and keeps syncing
after a 401, §6.1); a v0.5.7 client stops syncing at the first 401.

Node status effects ("active" means node status `active`, owner exists with status `active`,
and coordinator time strictly before `key_expires_at`; `policy.NodeActive`,
`core/policy/policy.go:147-156`, `server/coord/mesh.go:127-130`):

| Caller state | sync | renew | service-cert | ssh-cert / ssh-host-cert / gate | release, release files |
|---|---|---|---|---|---|
| active, strict, current certificate | 200 full map / 204 | 200 when due, else **429** (§7) | 200 | per 09/11 | per 10 |
| not active (quarantined, disabled, owner suspended, key expired), strict, current certificate | 200 **quarantined map** / 204 | 429 when not due, else 403 | 403 | 403 | allowed (per 10) |
| not strict (transferred/demoted) | **409** | 200 if active, else 403 (never "not due") | 409 | 409 | 409 (certificate retired, step 4) |
| certificate good for renewing only (step 3) | **409** | 200 if active, else 403 (never "not due") | 409 | 409 | 409 |
| relay-tranche node | **403** | as the rows above | 403 | per 09/11 | allowed |
| deleted, or certificate refused (step 3) | 401 | 401 | 401 | 401 | 401 |

Every column can additionally answer **429** when the node's bucket for that call (§3.1) is
empty, whatever the node's state (except the 401 and renew-only 409 cases, which `nodeAuth`
answers first). Up to v0.5.6 that held only for renew, the certificate calls and relay sync;
since v0.5.7 it also holds for sync, gate and the two release calls. A sync that is waiting can
also end in 429 because the same node started a newer one (§5.8).

---

## 3. Common request/response handling

- **Methods and routing.** Routes are registered with Go 1.22+ `http.ServeMux` method
  patterns (`server/coord/nodeapi.go:30-46`). A request to a known path with the wrong
  method gets **405** with an `Allow` header and the plain-text body
  `Method Not Allowed`; an unknown path gets **404** with plain-text
  `404 page not found`. These bodies are not JSON.
- **Request bodies.** The coordinator reads at most `MaxRequestBody` = 1 048 576 bytes
  (1 MiB) of the body (`core/api/api.go:47`, `server/coord/nodeapi.go:68-90`). A longer body
  is **silently truncated**, which then fails JSON parsing → 400. An empty body also fails
  parsing → 400 on endpoints that read a body (since v0.5.8 `gate` takes an empty body as an
  empty request, 11). **New in v0.5.8:** the whole body MUST arrive within **15 s** of the
  handler starting to read it (`bodyReadTimeout`); a body that does not is answered 400
  `malformed request` (the read fails), after the request has spent its rate-limit token.
  Clients MUST send the body promptly. `Content-Type` is not checked; clients SHOULD send
  `Content-Type: application/json` (the v0.5.8 client does, `client/control/control.go:175`).
- **Success bodies** are a single JSON value followed by a newline (Go
  `json.Encoder.Encode`), `Content-Type: application/json`
  (`server/coord/nodeapi.go:48-52`).
- **Error bodies** (every non-2xx produced by the node API itself) are
  `Content-Type: application/json` with

  | JSON | Type | Required | Meaning |
  |---|---|---|---|
  | `error` | string | yes | human-readable message; not a stable machine code |

  (`core/api/api.go:547-550`, `server/coord/nodeapi.go:54-56`). Clients MUST branch on the
  HTTP status, not on the message text.
- **Headers on every response** (added by the web layer, `server/web/web.go:236-249`):
  `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store`, `Cross-Origin-Opener-Policy: same-origin`,
  `Permissions-Policy`, and `Strict-Transport-Security: max-age=63072000` when the origin
  is HTTPS — except the 421 of `-node-api-mesh-only` (§2.1), which is written outside the web
  layer. Informative for clients.
- **Server timeouts:** `ReadHeaderTimeout` 10 s, `IdleTimeout` 2 min; no read/write
  timeout (long-polls hold the response open); request bodies as above
  (`publicServer`, `server/cmd/hyperspace/listen.go:32-41`). **New in v0.5.8:** request
  headers are limited to 64 KiB, and one HTTP/2 connection carries at most **32** concurrent
  streams.
- **Connection limits (new in v0.5.8).** The HTTPS listener serves at most
  `-max-conns` (default **1024**) connections at once and at most `-max-conns-per-client`
  (default **64**) from one client, where a client is an IPv4 address or an IPv6 /64; an IPv6 /56
  gets twice that and an IPv6 /48 or IPv4 /24 four times. A connection over a limit is closed as
  soon as it is accepted, before the TLS handshake; nothing is queued
  (`server/cmd/hyperspace/listen.go:58-87`, `server/ratelimit/conn.go:24-38`,
  `server/cmd/hyperspace/main.go:264-265`). Every node behind one NAT address holds one
  connection for its long-poll, so more than 64 nodes behind one public IPv4 address need the
  flag raised. A client sees a refused connection as a network error and MUST back off (§6.1).
  TCP keep-alive probes start after 60 s of silence.
- **Rate limiting:** see §3.1. Since v0.5.7 every endpoint behind `nodeAuth` is rate limited
  per node and answers 429 past its budget, `sync`, `gate`, `release` and release files
  included (up to v0.5.6 those four were not limited, and `sync` was never refused). Within
  `sync`, the maps a node is sent are still paced and, since v0.5.6, the changes it reports
  can be held back; neither refuses anything (§3.1). `relay/sync` is rate limited since
  v0.5.6. Clients MUST follow the backoff in §6.
- **Response size limits on the client (changed in v0.5.8):** the v0.5.8 client reads at most
  **64 MiB** of any JSON response and treats a longer one as an error of its own
  (`control: the coordinator's answer is larger than 64 MiB`) instead of parsing a cut-off body
  (`maxAnswer`, `readAnswer`, `client/control/control.go:55-58,153-164,189-192`), and 1 MiB for
  `ssh-cert` (`client/control/control.go:418`). Clients up to v0.5.7 read at most 4 MiB
  (4 194 304 bytes) and fail to parse a longer map, which by upstream's account is a map of some
  1 300 peers with keys in full. A coordinator MUST keep a signed map response under the limit of
  the clients it serves (4 MiB while v0.5.7 clients remain); a client that cannot read its map
  backs off and retries forever (§6). Naming ML-KEM keys by hash (§5.10) keeps a v0.5.8
  client's maps far smaller.

### 3.1 Per-node rate limits (new in v0.3.x)

Every call behind `nodeAuth` is rate limited **per node id** (the certificate's
`serialNumber`), with an in-memory token bucket per (class, node)
(`server/coord/limits.go:20-68,173-199`, `server/coord/nodeapi.go:37-45,151-157`,
`server/ratelimit/ratelimit.go`): since v0.3.x the calls that sign something or commit to the
store, since v0.5.6 relay sync, and **since v0.5.7** the calls that only read the store or the
disk (sync, gate configuration, the release manifest and release files), which until v0.5.6 a
node could repeat as fast as the coordinator answered. A bucket starts full (`burst` tokens),
refills continuously at one token per `every` up to `burst`, and each call takes one token:

| Endpoint | Class | Burst | Refill: one token every |
|---|---|---|---|
| `POST /api/v1/node/renew` | renew | 3 | 1 h |
| `POST /api/v1/node/ssh-host-cert` | host cert | 10 | 10 min |
| `POST /api/v1/node/service-cert` | service cert | 10 | 5 min |
| `POST /api/v1/node/ssh-cert` | SSH cert | 30 | 2 s |
| `POST /api/v1/enroll/start` (per client address, 02 §3.6) | enroll start | 10 | 1 min |
| `POST /api/v1/node/sync`, every request (**new in v0.5.7**; refused with 429) | sync | 100 | 2 s |
| `POST /api/v1/node/gate`, every request, long-polls included (**new in v0.5.7**; refused with 429; 11 §2) | gate config | 20 | 5 s |
| `POST /api/v1/node/release`, every request (**new in v0.5.7**; refused with 429; 10 §4.1) | release | 10 | 1 min |
| `GET /api/v1/node/release/{version}/{platform}/{name}`, every request, `HEAD` and `Range` requests included (**new in v0.5.7**; refused with 429; 10 §4.2) | release file | 6 | 30 min |
| `POST /api/v1/node/sync`, each time it is about to build a map for the node (**new in v0.5.2**; paced, never refused, §5.4) | sync map | 30 | 3 s |
| `POST /api/v1/node/sync`, only when an active node's report changes its stored state (**new in v0.5.6**; held back, never refused, §5.3 step 7) | sync change | 20 | 30 s |
| `POST /api/v1/relay/sync` (**new in v0.5.6**; 08 §4.2) | relay sync | 30 | 2 s |

- A refused call gets **429** with header `Retry-After: <n>`, `n` = the seconds until the
  next token rounded up to a whole number (at least 1), and the body
  `{"error":"too many requests; try again in <n>s"}` with the same `n`
  (`server/coord/limits.go:189-199`); the endpoint's own checks (including 409 for a
  non-strict caller) are not reached and the request body is not read.
- The limit is taken in one place for every class: after `nodeAuth` has accepted the
  certificate and before the endpoint's handler runs (`limited`,
  `server/coord/nodeapi.go:151-157`). A request that `nodeAuth` refuses (401, or since v0.5.8 the
  409 of a certificate good for renewing only, §2.3), one the mux refuses (404, 405) and one
  refused with 421 (§2.1) takes no token.
- The token is taken even if the call then fails for another reason (403, 409, 400, 404, 500,
  503, a 429 "not due" renewal, a 428 touch request, the 428 of a sync whose report hash is not
  on record (§5.10), the 429 of a replaced sync or gate poll, §5.8, a body that did not arrive
  within 15 s, §3) or the client goes away.
- At most 20 000 keys per class are tracked; the least recently used is forgotten (which only
  loosens its limit). All buckets are lost on a coordinator restart.
- The `sync` class (`limitSync`, `server/coord/limits.go:34,58-62`; **new in v0.5.7**) is an
  ordinary refusing class: every sync request of the node takes a token, whatever becomes of
  the request (a map, 204, 409, 400, 403, 428, 500, the 429 of §5.8, a request the client
  cancels).
  The budget is sized so that a node that behaves never meets it: such a node makes one sync
  per map it is sent, which the `sync map` class below bounds at 30 and then one per 3 s, and
  one per long-poll that ends without a map (55 s), against 100 and then one per 2 s here.
  Being refused is new for clients: up to v0.5.6 a coordinator never answered a sync with 429.
- The `gate config` class (`limitGateConfig`, `server/coord/limits.go:35,63`; **new in
  v0.5.7**) and the `release` and `release file` classes (`limitRelease`, `limitReleaseFile`,
  `server/coord/limits.go:36-37,64-65`; **new in v0.5.7**) are ordinary refusing classes too.
  They count every request of the calling node, whatever its tranche or state: a gate call by
  a node outside the gate tranches (403) takes a token, and so does every request for a
  release file, also one that ends in 404, a `HEAD`, each `Range` request of a download made
  in parts, and a conditional request answered 304.
- The `sync map` class (`limitSyncMap`, `server/coord/limits.go:31,52,178-186`;
  `server/coord/nodeapi.go:278-296`) uses the same buckets but is never answered with 429: a
  sync that is about to build a map for its node and finds the bucket empty waits until the
  next token is due (at most 3 s), then builds the map that is current by then (§5.4). Of the
  first four bullets only the last applies to it: its buckets too are bounded and lost on a
  restart. The token is taken for every map the coordinator builds for the node on sync, also
  one it then does not send because it changes nothing for the node (§5.9). **Changed in
  v0.5.8:** every build waits for its token, so one long-poll that is woken many times can wait
  many times (finding #104: each wake-up used to build at once after the first wait); up to
  v0.5.7 a request waited at most once and then built without a token.
- The `sync change` class (`limitSyncChange`, `server/coord/limits.go:32,53-56`; **new in
  v0.5.6**) is not answered with 429 either, and the same exception applies. It counts the
  changes one node makes to its own live state, each of which raises the map version for
  every node (and up to v0.5.6 sent every node a new map; since v0.5.7 only the nodes whose
  map it changes, §5.9): 20 at once, then one every 30 s. A sync whose report would change the node's stored state
  takes a token; when there is none the report is not stored, the request goes on to its
  long-poll as if it had reported nothing new, and the change waits for a later sync of that
  node (§5.3 step 7). A node's first report since the coordinator started, and every report
  of a node that is not active, takes no token.
- The `relay sync` class (`limitRelaySync`, `server/coord/limits.go:33,57`; **new in
  v0.5.6**) is an ordinary refusing class: the first four bullets apply to it. Its key is the
  calling node's id, whatever the node's tranche, and it runs before every check of the
  endpoint, so the 429 comes before the 409, 503, 400 and 403 of 08 §4.2, also for a caller
  that is not a relay.

A replacement coordinator SHOULD limit these calls similarly; the numbers above are what v0.5.7
and v0.5.8 clients are known to stay within in normal operation (renewal ≈ once every 3.5–4
days, host certificates on daemon start and sshd changes, service certificates on `subspace cert
issue`; one sync per long-poll or per map received, at least 1 s apart in v0.5.8, §6.1; one gate
call per zeropoint refresh, every 30 s up to v0.5.7 and one long-poll at a time since v0.5.8,
11 §3; one release call for `subspace update --check`, two and one release file for an update,
10 §6), and a relay syncs once per long-poll (55 s), or 1 s after an answer that changed its
configuration (08 §4.6). A coordinator that limits `sync` MUST leave room for that pattern: a
client that sends one sync at a time and starts the next as soon as the last was answered
with a map or 204 MUST NOT be refused. Clients MUST treat 429 as transient and SHOULD honour
`Retry-After`.

**Interop note:** no subspace client up to v0.5.8 reads `Retry-After`. Up to v0.5.7 renewals
are retried by the 30 s maintenance tick (§7.1), so a client whose renewals keep failing (e.g.
403 because it is not active) makes 3 calls and then one per hour gets through; the other
attempts get 429 and are logged as `certificate renewal: … (HTTP 429)`. A v0.5.8 client retries
a failed renewal after 1 min, doubling to 1 h (§7.1), so it stays within the budget. The relay does not read
`Retry-After` either: a 429 on relay sync is an error like any other to it (back-off 5 s
doubling to 60 s, serving on its cached configuration meanwhile; 08 §4.6). The same goes for
the 429s that are new in v0.5.7: the client's sync loop treats one as any other error (1 s
doubling to 60 s, §6.1), in v0.5.8 and in earlier clients back to v0.2.0; a refused gate call is passed
to zeropoint as a failed fetch, which keeps the configuration it has until its lease ends
(11 §3); a refused release call fails that `subspace update` (10 §4).

---

## 4. Endpoint index

| Method | Path | Auth | Request | Success | Other statuses | Spec |
|---|---|---|---|---|---|---|
| POST | `/api/v1/enroll/start` | none | `EnrollStart` | 200 `EnrollStartResponse` | 400, 403 (`Origin` not the coordinator's; new in v0.5.8), 429 | 02 |
| POST | `/api/v1/enroll/poll` | none | `EnrollPoll` | 200 `EnrollResult` | 202 pending, 403 denied, 410 expired/unknown, 400, 500 | 02 |
| GET | `/api/v1/root.pem` | none | — | 200 PEM (`application/x-pem-file`) | — | 01/02 |
| POST | `/api/v1/node/sync` | node, strict | `SyncRequest` | 200 `SignedNetMap`; 204 | 400, 401, 403, 409, 421, **428** (report hash not on record; new in v0.5.8, §5.10), **429** (rate limit, or replaced by a newer sync; new in v0.5.7), 500 | **§5** |
| POST | `/api/v1/node/renew` | node (`renewAuth`: strict not required, certificates good for renewing only accepted, §2.3) | `{}` (ignored) | 200 `CertResponse` | 401, 403, 421, **429** (rate limit or not due) | **§7** |
| POST | `/api/v1/node/service-cert` | node, strict | `ServiceCertRequest` | 200 `CertResponse` | 400, 401, 403, 409, 421, 429 | **§8** |
| POST | `/api/v1/node/ssh-cert` | node, strict | `SSHCertRequest` | 200 `SSHCertResponse` | **428** touch needed, 400, 401, 403, 409, 421, 429, 500 | 09 |
| POST | `/api/v1/node/ssh-host-cert` | node, strict | `SSHHostRequest` | 200 `SSHHostResponse` | 400, 401, 403, 409, 421, 429, 500 | 09 |
| POST | `/api/v1/node/gate` | node, strict, gate tranche | `GateConfigRequest` (new in v0.5.8; an empty body or `{}` is a request without a version) | 200 `GateConfig`; 204 (long-poll, new in v0.5.8) | 400 (new in v0.5.8), 401, 403, 409, 421, 429 (rate limit, new in v0.5.7; or replaced by a newer poll, new in v0.5.8), 503 | 11 |
| POST | `/api/v1/node/release` | node | `{}` (ignored) | 200 `ReleaseResponse` | 401, 404 none published, 409 (certificate good for renewing only, new in v0.5.8, §2.3), 421, 429 (new in v0.5.7), 500 | 10 |
| GET | `/api/v1/node/release/{version}/{platform}/{name}` | node | — | 200 binary (`application/octet-stream`; Go `http.ServeContent`, so also 206 for `Range`, 304 for `If-Modified-Since`/`If-None-Match`, 416, and `HEAD`; since v0.5.8 a request with `Accept-Encoding: gzip` and no `Range` may get the stored gzip copy whole, `Content-Encoding: gzip`, 10) | 401, 404, 409 (certificate good for renewing only, new in v0.5.8, §2.3), 421, 429 (new in v0.5.7) | 10 |
| POST | `/api/v1/relay/sync` | node, strict, relay tranche | `RelaySyncRequest` | 200 `RelaySyncResponse`; 204 | 400, 401, 403, 409, 421, 429, 503 | 08 |

421 appears only with `hyperspace serve -node-api-mesh-only` and a request not under the mesh
SNI (§2.1); 429 comes from the rate limits of §3.1, which since v0.5.7 cover every endpoint
with "node" in the Auth column (up to v0.5.6 not sync, gate, release and release files), from
`enroll/start`, from a renewal that is not due (§7) and from a sync or gate poll that a newer
one replaced (§5.8). **Since v0.5.8 every endpoint with "node" in the Auth column except
`renew` can answer 409** for a certificate that is good for renewing only (§2.3 step 4), before
its rate limit; 400 can also mean that the request body did not arrive within 15 s (§3).

Sources: `server/coord/nodeapi.go:30-46`, `core/api/api.go:35-45,405,632`; handlers in
`server/coord/{nodeapi,ssh,gate,release,relay}.go`. Status details for referenced
endpoints, for the index only:

- `ssh-cert` (`server/coord/ssh.go:85-239`): 409 not strict; 400 malformed JSON or bad
  `public_key`; 403 target unknown or without a grant to or from the caller (one answer for
  both since v0.5.6, 09 §4.1), policy denies, or principal not granted;
  **428** with an `SSHCertResponse` carrying `approve_url` and `approval` when a key touch
  is required and not yet approved (this 428 body is *not* an error object; at most 16
  pending touch approvals per calling node, the oldest dropped first, 09); **409**
  `calling node has no mesh address` (new; only for a caller without a mesh address, after
  policy has allowed it); 500 CA
  missing or signing failure.
- `ssh-host-cert` (`server/coord/ssh.go:288-339`): 409; 400 malformed or bad host key;
  403 node not active; 500 CA missing/signing. The response gains `fqdn` (09).
- `gate` (`server/coord/gate.go:67-135`, `gateConfig` at `server/coord/gate.go:139-184`): 429
  from the per-node rate limit, before anything else (new in v0.5.7, §3.1); 409; 503
  `route assertion key not ready`; 400 `malformed request` for a body that is neither empty nor a
  `GateConfigRequest` (new in v0.5.8); 403 unless the caller is an **active** node in a **gate**
  tranche. Its lease is 10 min (`server/coord/gate.go:26`). **Changed in v0.5.8:** its `version`
  is a digest of the configuration (compare for equality only; up to v0.5.7 it was the map
  version of §5.5), and a request that names the `known_version` and `lease_expires` it holds
  is a long-poll like §5.4: answered when the configuration is another or that lease is half
  over, 204 at the 55 s deadline, and **429** `replaced by a newer poll from this node` with
  `Retry-After: 1` when the same node starts another one (11). The response gains
  `revoked_serials` (11).
- `release` / release files (`server/coord/release.go:322-372`): 429 from the per-node rate
  limits, before anything else (new in v0.5.7, §3.1); no strict or status
  check beyond `nodeAuth` (whose renew-only 409, §2.3, is new in v0.5.8); 404 when nothing is published or the file is not found; 500 on
  `release` when the published release does not verify.
- `relay/sync` (`server/coord/relay.go:239-290`): 429 from the per-node rate limit, before
  anything else (new in v0.5.6, §3.1); 409; 503 `relay ticket key not ready`;
  400 (malformed, or since v0.5.6 a `day` that is not a date); 403 unless an active relay;
  long-poll identical in shape to §5.4 but answers when
  `version != known_version` (not `>`; since v0.5.8 `version` is a digest of the relay's
  configuration, not a counter). The response gains `revoked_serials` and, in v0.5.8, `serves`
  (08).

---

## 5. `POST /api/v1/node/sync`

The node's long-poll for its network map. It doubles as the node's state report
(endpoints, ports, observed peer addresses, versions).

### 5.1 Request: `SyncRequest` (`core/api/api.go:107-156`)

| JSON | Type | Encoding | Presence | Meaning |
|---|---|---|---|---|
| `known_version` | uint64 | number | always | `version` of the map the node currently applies; `0` = none |
| `endpoints` | []AddrPort | strings | omitempty | the node's own local candidate addresses, **in preference order** |
| `wg_port` | uint16 | number | always | the node's WireGuard UDP listen port |
| `pq_port` | uint16 | number | always | the node's PQ-exchange UDP port (v0.5.8 client: `wg_port + 1`) |
| `ssh_port` | uint16 | number | omitempty | port of the daemon's managed sshd on the mesh address; 0/absent = not running |
| `observed` | []ObservedEndpoint | objects | omitempty | where this node currently sees its peers (§5.2) |
| `mapped` | []AddrPort | strings | omitempty | this node's public mapping(s) as relays echo them (userspace datapath only) |
| `nat` | string | — | omitempty | `""`, `"none"`, `"endpoint-independent"`, `"symmetric"`, `"unknown"` |
| `client_version` | string | — | always | the client release, e.g. `"v0.5.8"` |
| `ssh_host_legacy` | bool | — | omitempty | **new in v0.3.x.** `true` when the system sshd was configured by a pre-v0.3.0 `subspace ssh setup-host` (it accepts only plain-login SSH principals). **Changed in v0.5.7:** the coordinator still accepts and stores the field, but nothing reads it: SSH user certificates carry `<login>@<target fqdn>` only (09). Up to v0.5.6 the coordinator added the plain login to SSH certificates for a node that reported `true` while it ran no managed sshd |
| `datapath` | string | — | always | `"kernel"` or `"userspace"` |
| `os` | string | — | always | Go `GOOS`, e.g. `"linux"`, `"darwin"` |
| `arch` | string | — | always | Go `GOARCH`, e.g. `"amd64"`, `"arm64"` |
| `caps` | []string | strings | omitempty | **new in v0.5.8.** Optional sync features the client understands (§5.10): `"kem-hash"`, `"report-hash"`. A coordinator ignores names it does not know and uses a feature only with a client that lists it |
| `report_hash` | bytes | base64 (std, padded) | omitempty | **new in v0.5.8.** 32-byte `ReportDigest` (§5.10) standing for the report fields above, sent *in place of* them when the report is the one the coordinator last took from this node. Only with a coordinator that lists `report-hash` (§5.10) |
| `need_kem` | bool | — | omitempty | **new in v0.5.8.** `true` asks for every peer's ML-KEM key in full: set after a map named by hash a key the node does not hold (§5.10) |
| `instance` | string | — | omitempty | **new in v0.5.8.** The daemon session's restart token: random, made each time the tunnel comes up (v0.5.8: 8 random bytes as 16 lowercase hex characters, `client/daemon/daemon.go:530-538`). The coordinator passes it to the peers that may open connections to this node; a change tells them the node started over (§5.3, 04) |

`ObservedEndpoint` (`core/api/api.go:777-780`):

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
  "client_version": "v0.5.8",
  "datapath": "kernel",
  "os": "linux",
  "arch": "arm64",
  "caps": ["kem-hash", "report-hash"],
  "instance": "3f9a1c07d2b4e815"
}
```

### 5.2 What a client sends (v0.5.8 behaviour; normative where marked)

Recomputed on every iteration of the sync loop (`syncRequest`, `client/daemon/sync.go:152-172`):

- `endpoints`: every address on every interface that is up and not loopback, excluding
  link-local, `100.64.0.0/10` (CGNAT/Tailscale) and IPv4 `/32` (point-to-point tunnel)
  addresses, each paired with `wg_port`; the address the OS uses as the source for the
  default route (UDP "connect" to `192.0.2.1:9`) is moved to the front; then the list is
  cut to **8** entries (`client/daemon/daemon.go:807-847,1551-1561`). Order is the node's
  preference and the coordinator preserves it (§5.3).
- `observed`: for each WireGuard peer whose current endpoint is valid, not a relay
  virtual address, not loopback, and whose last handshake is at most **15 minutes** ago
  (`observedFor`; **changed in v0.5.7**: up to v0.5.6 it was 150 s, and by upstream's account
  an idle session's handshake is older than that every other minute, so its observation
  came and went, each time a counted change, §5.3 step 7), one
  entry `{peer: <node id from the current map>, addr: <that endpoint>}`
  (`client/daemon/daemon.go:1520-1549`). **Since v0.5.2** the list is sorted by `peer`
  (byte order), then by `addr` (IPv4 before IPv6, then by address, then by port), so an
  unchanged set of observations is the same report on every sync
  (`client/daemon/daemon.go:1543-1547`).
- `mapped` and `nat`: only on the userspace datapath (from the relays, see 07)
  (`client/daemon/sync.go:168-170`). A v0.5.8 Linux node behind NAT uses the userspace
  datapath by default (02 §3.2), so it reports them too.
- `ssh_port`: the managed sshd's current port, 0 if not running.
- `ssh_host_legacy`: whether `/etc/ssh/sshd_config.d/50-subspace.conf` exists without an
  `AuthorizedPrincipalsCommand ` line (`client/sshd/sshd.go:674-679`). The v0.5.8 client still
  sends it; v0.5.7 and v0.5.8 coordinators do nothing with it (§5.1).
- `caps` (**new in v0.5.8**): the v0.5.8 daemon lists `kem-hash`, and its control client adds
  `report-hash` (`client/daemon/sync.go:164-166`, `client/control/control.go:284-288`), so
  every v0.5.8 sync request carries `"caps":["kem-hash","report-hash"]` in that order.
- `need_kem` (**new in v0.5.8**): `true` on the sync after a map that named a peer's ML-KEM key
  by a hash the node holds no key for; `false` again once a map is taken (§5.10, §6.1).
- `instance` (**new in v0.5.8**): the token made when this tunnel session started
  (`bareSession`, `client/daemon/daemon.go:530-538`); the same on every sync of the session,
  new after the daemon restarts or the tunnel is brought down and up.
- In place of the report (**new in v0.5.8**), the request may carry only `known_version`,
  `caps`, `report_hash` and `need_kem`, under the conditions of §5.10.
- A client SHOULD emit `observed` in a canonical order (for example sorted by `peer`,
  then `addr`); the client does since v0.5.2 (above). **Interop note:** clients up to v0.5.1
  iterate a Go map, so their order is random. Coordinators up to v0.5.1 compare the list in
  order, so there a node with two or more live peers raises the map version on many syncs,
  which wakes every long-poll in the mesh with a newly signed map, after which every node
  syncs again. That is harmless for correctness but costly: upstream reports 139 GB sent by
  one coordinator in six hours (commit 1873261). A v0.5.2 or later coordinator stores `observed`
  sorted (§5.3), so no client's order matters to it, and it paces the maps it sends to a
  node whatever the cause (§5.4). A v0.5.2 or later client sends the same order every time, so it no
  longer triggers an older coordinator (older clients in the same mesh still do).

### 5.3 Coordinator processing (`server/coord/nodeapi.go:160-258`)

**New in v0.5.7:** before anything below, right after `nodeAuth`, the request takes a token
from the calling node's `sync` bucket (§3.1: 100, then one per 2 s). Without one it is
answered **429** `{"error":"too many requests; try again in <n>s"}` with `Retry-After`, and
none of the steps below runs: the body is not read and the report is not recorded
(`server/coord/nodeapi.go:37,151-157`).

Then, in this order:

1. If not strict → **409** `{"error":"node identity changed; renew the node certificate"}`
   (body not read).
2. **New in v0.5.8:** set the response header `Subspace-Sync-Caps: kem-hash, report-hash`
   (§5.10). Every answer from here on carries it (400, 403, 428, 200, 204, 500 and the 429 of
   §5.8); the 401, 409 and rate-limit 429 before it do not.
3. Parse the body (§3) → **400** `{"error":"malformed request"}` on failure.
4. If the caller's node is in the relay tranche → **403**
   `{"error":"relays are not mesh peers; use /api/v1/relay/sync"}`.
5. **New in v0.5.8:** if `report_hash` is non-empty, the report is the one stored under that
   hash: if the coordinator holds, for this node, a report whose `ReportDigest` (§5.10) equals
   `report_hash`, that report's state is used as the node's live state below and every report
   field of the request is ignored; otherwise → **428**
   `{"error":"no report on record under this hash; send the report in full"}` and nothing below
   runs (no state recorded, no earlier sync ended). If `report_hash` is empty, the request is a
   full report: its state is built as in step 6 and kept, with its `ReportDigest`, as the node's
   last report (replacing the one before; in memory, one per node, lost on restart)
   (`reportByHash`, `saveReport`, `server/coord/coord.go:532-554`;
   `server/coord/nodeapi.go:191-206`). It is kept whether or not step 7 then holds the change
   back. `last_seen` and `public` (below) are always taken from this request.
6. Build the node's live state and store it **in memory only** (not in the persistent
   store, not audited) (`reportedState`, `server/coord/nodeapi.go:373-405`; fields at
   `server/coord/coord.go:116-140`):
   - `wg_port`, `pq_port`, `ssh_port`, `ssh_host_legacy` copied; `last_seen` = now.
   - `instance` (**new in v0.5.8**): kept if 1–32 bytes of `a-z`, `0-9`; anything else becomes
     `""` (`cleanInstance`, `server/coord/enroll.go:118-125`).
   - `client_version`: kept if empty or, after ASCII lower-casing, 1–64 bytes of `a-z`, `0-9`,
     `.`, `-`, `+`, `_`; anything else becomes `""` (`cleanVersion`,
     `server/coord/enroll.go:109-116`). (v0.2.x stored any string.)
   - `datapath`: kept only if `kernel` or `userspace`; anything else becomes `""`
     (`server/coord/nodeapi.go:418-424`). (v0.2.x stored any string.)
   - `nat`: kept only if one of `none`, `endpoint-independent`, `symmetric`, `unknown`;
     anything else becomes `""` (`server/coord/nodeapi.go:427-433`).
   - `endpoints`: each entry is unmapped (`::ffff:a.b.c.d` → `a.b.c.d`) and kept if *usable*
     (below), not already present, and fewer than **16** kept so far; order preserved
     (`server/coord/nodeapi.go:379-385`, `server/coord/netmap.go:24`). (v0.2.x kept any valid
     address, including port 0, loopback and link-local, and did not unmap.)
   - `observed`: for each entry, the address is unmapped (`::ffff:a.b.c.d` → `a.b.c.d`);
     it is dropped if `peer` is empty, equals the caller's own id, the address is not
     *usable* (below), it duplicates an earlier kept entry, or **64** are already kept.
     Unknown peer ids are kept here and filtered later (04 §6.2). **New in v0.5.2:** the kept
     entries are then sorted by `peer` (byte order), then by address (IPv4 before IPv6, then
     by address, then by port) (`server/coord/nodeapi.go:386-397`); the 64 kept are still
     the first 64 acceptable entries in the order the node sent them.
   - `mapped`: each entry kept if usable, not a duplicate, and fewer than **8** kept
     (not unmapped).
   - *Usable* (`usableAddr`, `server/coord/nodeapi.go:407-415`): valid, port ≠ 0, and the IP
     is not unspecified, multicast, loopback, or link-local unicast, and (**new in v0.5.7**)
     has no IPv6 zone and lies in none of the deployment's `mesh_cidr` prefixes (13 §13.1).
     The test applies alike to `endpoints`, `observed[].addr` and `mapped`; an entry that
     fails it is dropped without an error and the rest of the report is used. For `endpoints`
     and `observed` the test is made after unmapping, so `::ffff:a.b.c.d` is judged as
     `a.b.c.d`; a `mapped` entry is judged as sent.
     **Interop note:** a coordinator up to v0.5.6 kept zoned addresses (`fe80::1%eth0` is
     link-local and was dropped anyway, but `2001:db8::1%eth0` was kept) and addresses inside
     the mesh, and passed them to peers as candidates (04 §6.3). By upstream's account a
     zoned candidate made a kernel-datapath node refuse its whole peer update (finding #30).
     v0.5.7 and later clients discard such candidates themselves (04 §12.5), so they are safe
     with an older coordinator; clients up to v0.5.6 rely on the coordinator. A coordinator MUST NOT pass a
     reported address that has a zone on to peers, and SHOULD drop reported addresses inside
     the mesh ranges. (`public`, below, is not a reported address and is not put through
     this test.)
   - `public`: the IP part of the TCP peer address of this request (`RemoteAddr`),
     unmapped. This is the node's NAT's public address when behind NAT. It is exposed to
     the node as `self.public_addr` and to peers as a candidate (04 §6.3). A coordinator
     behind a TCP/TLS-terminating proxy would see the proxy instead; v0.5.8 terminates TLS
     itself. It is taken from every request, also one that reports by hash (step 5).
7. Record the node's live state (`updateState`, `server/coord/coord.go:504-530`; the
   comparison is `sameForMaps`, `server/coord/coord.go:493-501`). The report counts as a
   **change** when there was no stored state, or when any of `client_version`, `instance`
   (**new in v0.5.8**), `endpoints`, `public`, `wg_port`, `pq_port`, `ssh_port`, `observed`,
   `mapped` (**changed in v0.5.8:** any change of it, whatever `nat` says) or the node's
   *mapped candidates* differs from the stored state. **Changed in v0.5.8:** the mapped
   candidates are the `mapped` entries that are IPv6, or IPv4 and equal to `public`, when `nat`
   is `endpoint-independent`, and none otherwise (`server/coord/coord.go:140-159`; up to v0.5.7
   every `mapped` entry when `nat` was `endpoint-independent`, finding #36): they become
   candidates in peers' maps (04 §6.3), so a change must reach the peers; `mapped` itself
   counts because a peer's observation can confirm an entry of it as a candidate (04 §6.3).
   `last_seen`, `datapath`, `ssh_host_legacy`, and `nat` where it changes no mapped candidate
   do not count. The comparison is order-sensitive for `endpoints` and `mapped`. `observed` is
   compared as stored, i.e. sorted, so since v0.5.2 a report that lists the same observations
   in another order is not a change (up to v0.5.1 it was, see §5.2). (v0.2.x ignored `mapped`
   and `nat` entirely.) Because `instance` counts, a daemon restart of a v0.5.8 node is a
   change that reaches its peers (04).

   What is then done depends on the node (**changed in v0.5.6;** up to v0.5.5 every report
   was stored and every change incremented the **live-state counter** and woke every waiting
   long-poll):
   - *Active node, change.* "Active" is §2.3's, evaluated once when the request arrives
     (`server/coord/nodeapi.go:177-186,211`). The change takes a token from the node's
     `sync change` bucket (§3.1: 20, then one per 30 s), except the first report since the
     coordinator started, which needs none. With a token, or none needed, the report replaces
     the stored state, the live-state counter is incremented and every waiting long-poll wakes
     (§5.4). Without one the change is **held**: the stored state stays as it was, only its
     `last_seen` is set to now, the counter is not incremented and nobody wakes. The request
     is neither refused nor told: it goes on to step 8 like a report that changed nothing.
     Nothing is queued. The node's next sync reports its state at that time and is judged in
     the same way, so a held change takes effect at the first sync the node makes once a
     token is due.
   - *Active node, no change.* The report replaces the stored state (which refreshes
     `last_seen`, `datapath`, `ssh_host_legacy`, `nat` and a `mapped` that is not a
     candidate). No counter, no wake-up.
   - *Node that is not active* (quarantined, disabled, owner suspended or missing, keys
     expired). The report replaces the stored state, changed or not, without a token, and
     the counter is **not** incremented: such a node is in nobody's map, so its reports send
     nobody a map. The state is in place when the node becomes active again, which takes a
     store commit and so raises the version by itself (§5.5).

   A client cannot see whether its change was held and needs no new behaviour: it keeps
   syncing as in §6. What it can observe is delay: until the change is taken, peers' maps
   and the coordinator's own answers keep the node's previous `endpoints`, ports (so also the
   `ssh_port` behind 04 §2.8 and 09 §4.1), `client_version` and observations. A coordinator
   MAY bound a node's changes differently or not at all, but it MUST NOT answer a sync with
   an error on that account, and it MUST apply a change it held back when the node reports it
   again later.
8. **New in v0.5.7:** make this request the node's one sync, ending the node's earlier sync
   if one is still waiting (§5.8). Then long-poll (§5.4). A request that ended in step 1, 3,
   4 or 5, or with the 429 above, never gets here and ends no earlier sync.

### 5.4 Long-poll semantics

```
deadline := now + LongPoll            (LongPoll = 55 s, api.DefaultLongPoll)
if less than StartHold (5 s) has passed since the coordinator started
   and known_version != 0:                                             (new in v0.5.8)
    wait for the rest of it
        deadline → reply 204; replaced by a newer sync → reply 429 (§5.8);
        client gone → return without a response
known := known_version                (the version this node is up to date with)
granted := false                      (new in v0.5.8)
limited := false                      (new in v0.5.8)
loop:
    ver := version()                  (§5.5)
    rec := the coordinator's record of the map it last sent this node (§5.9), if any
    holds := rec exists and rec.version == known_version               (new in v0.5.7)
    stale := holds and now >= rec.lease_expires - 12 h                 (new in v0.5.7)
    lost  := not holds, or need_kem, or (rec named ML-KEM keys by hash
             and the request does not list "kem-hash")                (new in v0.5.8)
    if ver != known or ((lost or stale) and not limited):
        if not granted:                                                (changed in v0.5.8)
            take a token from this node's "sync map" bucket (§3.1)
            if there was none:
                wait until the next token is due (≤ 3 s), take it, granted := true
                    deadline → reply 204; replaced → reply 429 (§5.8);
                    client gone → return without a response
                go to loop
        granted := false
        if replaced by a newer sync → reply 429 (§5.8)
        build the node's map at version ver
        same := rec exists and digest(map) == rec.digest              (§5.9)
        if same and not lost and not stale:
            known := ver              (nothing new for this node: send nothing, go on waiting)
        else if same and lost and rec was itself a resend
                and less than ResendEvery (1 min) has passed since rec was sent:   (new in v0.5.8)
            known := ver, limited := true, and arm a timer for when ResendEvery has passed
        else:
            put the peers' ML-KEM keys in, in full or by hash (§5.10), sign the tickets and the
            map, record (ver, digest, lease_expires, sent now, resend := same and lost,
            the map's peers, whether it named keys by hash) for this node,
            reply 200 SignedNetMap
    wait for: any store commit that changes a watched table | any increment of the
              live-state counter | the resend timer | deadline | replaced by a newer sync
              | client gone
        store commit, counter → go to loop
        resend timer → limited := false, go to loop
        deadline    → reply 204 No Content (empty body)
        replaced    → reply 429 (§5.8)
        client gone → return without a response
```

(`server/coord/nodeapi.go:213-368`, `core/api/api.go:48`, `server/coord/coord.go:54-64,161-167`)

Up to v0.5.6 the loop had no `known`, `holds`, `refresh` or digest and no 429: it built,
signed and sent a map whenever `ver != known_version`, and otherwise waited. v0.5.7 had the
record and the digest but no start hold, no `lost` and no resend limit: it built and sent a
map whenever the node did not hold the recorded one (*refresh* = not *holds* or *stale*), and
it waited for a `sync map` token at most once per request.

- **When a map is sent (changed in v0.5.7 and v0.5.8).** The coordinator MUST send a node a map,
  without waiting for the long-poll deadline, when the map it would build differs from the map
  the node holds in anything but `version`, `issued`, `lease_expires` and the signatures and
  times of `tickets` and `relay_tickets`, and when it cannot tell which map the node holds. In
  particular `known_version = 0` gets a map, and a node holding a version issued before a
  coordinator restart gets the current map (after the start hold below). A version under
  which the node's map says the same as the one it holds need not be sent, and v0.5.7 and
  v0.5.8 do not send it (§5.9); a coordinator up to v0.5.6 sent a map for every version, so
  there `ver != known_version` alone decided, and a node whose own report incremented the
  live-state counter (§5.3 step 7) always got a map back. Up to v0.5.1 the answer was always
  immediate.
- **Resend limit (new in v0.5.8, finding #105).** A node that says it does not hold the map it
  was last sent (it reports another `known_version`, sets `need_kem`, or no longer lists
  `kem-hash` after a map that named keys by hash), while the map it would be sent is that same
  map again, is sent it again **once at once**, and then at most once per `ResendEvery`
  (1 min) for as long as it keeps saying so (`server/coord/nodeapi.go:311-330`); meanwhile its
  syncs wait like any other (and end in 204 at the deadline unless something changes). A map
  whose content changed is sent at once as always. A client MUST therefore report the version
  of the map it applies (§5.9); one that keeps failing to take a map gets it at most once a
  minute. Up to v0.5.7 such a node was sent the map on every sync.
- **Start hold (new in v0.5.8, finding P7).** For `StartHold` = 5 s after the coordinator
  process started, a sync whose `known_version` is not 0 waits before anything else (still
  within its 55 s); the node then gets one map built after the other nodes had time to report
  in, instead of one for each of their first reports. A sync with `known_version: 0` is not
  held. Live state is in memory only, so after a restart each node's first sync is a change to
  every map it is in.
- **Map pacing (new in v0.5.2, changed in v0.5.8).** Each map built for a node on sync takes a
  token from that node's `sync map` bucket: 30 builds at once, then one more every 3 s (§3.1).
  A sync that is about to build a map while the bucket is empty waits until the next token is
  due (at most 3 s), takes it, and then builds the map that is current at that time. Since
  v0.5.8 this applies to **every** build of the request, not only the first (finding #104), so
  a sync that is woken many times waits many times, and a wait that reaches the long-poll
  deadline ends the request with **204**; the node's next sync is then due the map at once
  (subject to the same pacing). Up to v0.5.7 a request waited at most once, after which the
  map was built without a token, pacing never produced a 204, and a map was sent at most about
  58 s after the request arrived. Pacing never produces a 429. The token is taken before the
  map is built, also when building then fails (500) and, since v0.5.7, when the map is then
  not sent because it changes nothing for the node (§5.9). A coordinator MAY pace differently,
  but it MUST NOT withhold, beyond a bounded delay, a map a node is due under the first bullet.
- The comparison of versions is **inequality** (since v0.2.1; v0.2.0 used strictly greater,
  see §5.5) (`server/coord/nodeapi.go:276-278`).
- Any wake-up re-evaluates. Versions are mesh-global, so a change anywhere (any store
  commit that changes a watched table, any increment of the live-state counter: a node's
  counted change of state, §5.3 step 7, or since v0.5.6 an expiry, §5.5) wakes every waiting
  sync. Each then has its node's map built again, at the price of one `sync map` token, and
  since v0.5.7 sends it only if it differs from the map the node holds (§5.9). Up to v0.5.6
  every waiting node was sent the freshly built map, also when its content was unchanged apart
  from those fields. Commits that only append to the audit/SSH-log journal, and since v0.5.8
  commits that touch only unwatched tables (§5.5), do not wake anyone.
- 204 means "no map for this node in this long-poll". It carries no body. Since v0.5.7 it does
  **not** mean that the coordinator's version equals `known_version`: the version may have
  moved any number of times without changing this node's map. A node that gets 204 asks again
  with the same `known_version`; if the version has moved since that map, the coordinator
  builds the node's map once more (one token), finds it unchanged and waits.
- `LongPoll` MUST be below the client's response-header timeout (70 s in v0.5.8, §6.4);
  v0.5.8 uses 55 s, not configurable; the start hold and pacing waits run within it (up to
  v0.5.7 a pacing wait could add up to 3 s to it).
- **428** (new in v0.5.8): `report_hash` names no report on record (§5.3 step 5, §5.10);
  answered before the long-poll starts.
- **429** (new in v0.5.7): the node's `sync` budget is used up (§3.1, before any of this), or
  a newer sync of the same node took this one's place (§5.8).
- **500** `{"error":"..."}` if building or signing the map fails (e.g. the node was
  deleted between authentication and build: `"node not found"`; or ticket signing fails).

### 5.5 Map versions

- `version()` = *store state sequence* + *live-state counter*
  (`server/coord/coord.go:568-573`). The store state sequence is the sequence number of the
  last commit of the coordinator's write-ahead log that changed a *watched* table
  (`Store.Watch`, `server/store/store.go:432-443`): admin actions, enrollments, renewals
  (including the first use of a renewed certificate, §2.3 step 6), service certificates,
  touch-approved SSH certificates, …. Commits that only append to the audit or SSH-issuance
  journal — `ssh.host-cert` and `ssh.cert` without a touch — **do not** raise it (new in
  v0.3.x; v0.2.x used the plain commit sequence, so every SSH certificate woke the whole mesh).
  **New in v0.5.8:** neither do commits that touch only *unwatched* tables: security-key
  credentials (sign counts of sign-ins), sessions, registration links, relay usage, the kept
  renewal answers and the restore stamp (`Unwatched`, `server/db/db.go:340-342,369-371,
  435-437,555-557,580-583,597-600`; 13); up to v0.5.7 every sign-in and every relay usage
  report raised the version for the whole mesh. After a restart it equals the
  last commit's sequence. The live-state counter is in memory; since v0.2.1 it
  starts at the coordinator's wall clock in **Unix milliseconds** when the process starts
  (`server/coord/coord.go:175-178`), so in practice versions keep growing across restarts (the
  new start value exceeds the old one by the milliseconds elapsed, which outweighs the
  live-state increments the previous process made, unless it made more than one per
  millisecond on average or the clock stepped back).
- **Expiries (new in v0.5.6;** `RunExpiries`, `server/coord/coord.go:377-411`;
  `Snapshot.NextExpiry`, `core/policy/policy.go:158-184`; started by `hyperspace serve`,
  `server/cmd/hyperspace/main.go:347`**).** Three things change what maps contain by the
  clock alone, without a commit: a pinhole reaching `expires_at`, an active route reaching
  `review_at`, and a node's `key_expires_at` passing (04 §2.1, §2.5). At each such instant the
  coordinator increments the live-state counter, which wakes every waiting sync, so every
  node has a map built after the instant (subject to the pacing of §5.4), in which the
  pinhole or route grants nothing or the node is no longer active, and since v0.5.7 is sent
  it if the instant changed its map (§5.9; up to v0.5.6 every node was sent one). It logs
  `a pinhole, route review date or node key expired; sending new maps`. Up to v0.5.5 nothing
  raised the version then, and a destination kept the inbound rule of an ended pinhole or
  route until an unrelated change raised the version or its own lease ended (at most 24 h).
  A coordinator MUST send every node whose map such an instant changes a new map without
  waiting for another change; raising the version for all nodes, as v0.5.6 to v0.5.8 do, is
  one way.

  *(Informative.)* The instant is the earliest time later than now among the `expires_at` of
  every pinhole, the `review_at` of every route with status `active`, and the
  `key_expires_at` of every node with status `active` (whatever its owner's status). The
  job sleeps until then, recomputes whenever the store changes, and looks again at least
  once an hour; a wake-up that finds the instant not reached by the coordinator's clock
  raises nothing. One increment is made per instant, also when the instant changes no map
  (a pinhole between nodes that are not active, for example). Entries of `revoked_certs` and
  `service_certs` reaching `not_after`, which shortens `revoked_serials` (04 §4), are not
  among these instants. Relay sync does not wait on this counter, but **since v0.5.8** relay
  sync and gate long-polls wake at the same instants (a separate signal; 08 §4.4, 11).

  **Interop note (what remains):** inbound rules carry no expiry of their own (04 §8.4), so
  a client learns that a pinhole or a route ended only from its next map. A node that cannot
  reach the coordinator at that instant, and every node while the coordinator is down, keeps
  admitting on its last map until it syncs again or that map's lease ends (§6.3; at most
  24 h after its `issued`). A client needs no new behaviour for this: the map arrives as an
  ordinary 200.
- Within one coordinator process both summands only grow, so the versions of the maps a
  node receives never decrease. Up to v0.5.6 they were strictly increasing; **since v0.5.7**
  two maps in a row can carry the same version, when a lease is refreshed while the version
  stood still (§5.9), and a node no longer sees every version that would have reached it
  before. A map's `version` is the value of `version()` at build time.
- The version is global, not per node; two nodes' maps of the same version are built from
  the same store state and live state.
- A client MUST treat `version` as opaque except for echoing it as `known_version`. Clients
  apply verified maps regardless of their version (no monotonicity check on `version`), but
  the v0.5.8 client (like every client since v0.3.0) refuses a map whose **`issued`** time is
  earlier than the `issued` of the map it currently applies (§5.6)
  (`client/daemon/sync.go:331-335,367-372`).
- **Restart behavior (since v0.2.1):** because the live-state counter starts at the
  clock and the long-poll answers any version difference (from v0.2.1 to v0.5.6; for v0.5.7 and later
  see the end of this item), a node holding a map from before a
  coordinator restart receives the current map on its next sync. **Interop note:** v0.2.0
  coordinators started the counter at 0 and answered only `ver > known_version`, so nodes
  could stall with stale maps after a restart (see the v0.2.0 contract). Versions may still
  go *down* if the coordinator's clock steps backwards across a restart; v0.5.7 and v0.5.8
  coordinators answer anyway and clients accept the version. **Since v0.5.7** the restarted
  coordinator also has no record of the maps it sent before, so every node is sent one map on
  its first sync after a coordinator restart, whatever `known_version` it reports (§5.9); since
  v0.5.8 a node that reports a map is sent it after the 5 s start hold (§5.4). A replacement
  coordinator MUST send its current map to a node that holds a map from before its restart
  (answering every `known_version` that differs from its current version, as coordinators
  from v0.2.1 to v0.5.6 did, is one way) and SHOULD keep versions increasing across
  restarts.
- **Lease refresh (new in v0.5.7).** A node that holds the map the coordinator last sent it
  is sent its map again, built and signed anew (the current version, a new `issued` and
  `lease_expires`, new tickets), once half or less of the 24 h lease of the map it holds is
  left, whether or not anything changed (§5.9). A node that keeps syncing therefore gets a
  map at least about every 12 h and its lease does not run out while it can reach the
  coordinator. A coordinator SHOULD send a node a newly issued map before the lease of the
  map the node holds ends, early enough for the node to receive it; a coordinator that
  withholds maps as in §5.9 MUST, because nothing else then renews the lease of a node whose
  map does not change. v0.2.x to v0.5.8 clients accept such a map.
- **Interop note (idle lease, coordinators up to v0.5.6):** those coordinators sent a map
  only when the version changed and never re-issued one because its lease was ageing. In a
  mesh where no commit, no counted live-state change and (in v0.5.6) no expiry of the kind
  above happened for 24 h, every client's lease expired; a
  client whose map had peers failed closed (removed all peers) and sent `known_version: 0` on
  its next poll, which restored service within roughly one long-poll period (≤ ~85 s).
  Journal-only commits, which have not changed the version since v0.3.x, made such idle
  periods slightly more likely. v0.5.7 and v0.5.8 clients behave the same way toward such a
  coordinator (§6.3).

### 5.6 Response 200: `SignedNetMap` (`core/api/api.go:233-263`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `payload` | bytes | base64 (std, padded) | the UTF-8 JSON encoding of a `NetMap` (04 §8) |
| `sig` | bytes | base64 (std, padded) | 64-byte Ed25519 signature |

Signature: `sig = Ed25519.Sign(coordinator_identity_key, "subspace-netmap-v1\x00" || payload)`
where the context is the 19 ASCII bytes `subspace-netmap-v1` followed by one 0x00 byte, and
`payload` is the exact decoded byte string (no re-serialization). The coordinator identity
key is the Ed25519 key whose public half (32 bytes) the node received as
`coordinator_key` at enrollment (02, 01).

A client MUST:

1. base64-decode `payload` and `sig`;
2. reject the map unless the pinned key is exactly 32 bytes and
   `Ed25519.Verify(pinned, context || payload, sig)` holds;
3. JSON-decode `payload` (unknown fields ignored);
4. reject the map unless `self.node_id` equals its own node id
   (`client/daemon/sync.go:323-326`);
5. reject the map if its `issued` is earlier than the `issued` of the map it currently applies
   (new in v0.3.0; `client/daemon/sync.go:327-335`, `newerMap` at `client/daemon/sync.go:367-372`),
   so a correctly signed older map replayed within its lease cannot undo a quarantine or a
   revocation. Equal `issued` is accepted. The closed map a client applies when it fails closed
   (§6.3; zero `issued`) never blocks a later map. **Exception (new in v0.4.0):** if the held map's `issued` is more
   than 5 minutes ahead of the client's clock (it came from a coordinator whose clock ran
   ahead), a map whose `issued` is within 5 minutes of the client's clock is accepted.

6. **New in v0.5.8, only for a client that lists `kem-hash` (§5.10):** resolve the peers whose
   ML-KEM key the map names by hash (`mlkem_static_sha256`) from the keys the client keeps; if
   any is left without a key, do not apply or store the map, keep the map held, and sync again
   with `need_kem: true` and the `known_version` of the map actually held
   (`client/daemon/sync.go:336-341`).

`version` plays no part in these checks. Since v0.5.7 a map can arrive that carries the
version of the map the client already holds, with a later `issued` (a lease refresh, §5.9);
a client MUST apply it like any other map that passes steps 1–6.

A rejected map MUST NOT be applied. (v0.5.8 records the error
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
| 200 | `SignedNetMap` | the node is due a map (§5.4): its map changed, the coordinator has no record that the node holds the map it last sent it (since v0.5.8 at most once a minute when that map would be sent again unchanged), or the lease of that map is half over (immediately, or when a change arrives before the deadline; since v0.5.2 up to 3 s later per build when the node's maps are being paced; since v0.5.8 after the 5 s start hold). Up to v0.5.6: whenever `version != known_version`. Since v0.5.7 the map's `version` can equal `known_version` (§5.9) |
| 204 | none | 55 s passed without the node being sent a map (since v0.5.8 also when a pacing wait reached the deadline, §5.4). Up to v0.5.6 this meant the version still equalled `known_version`; since v0.5.7 the version may have changed (§5.9) |
| 400 | error | body not valid JSON for `SyncRequest` (including empty or >1 MiB), or (since v0.5.8) not received within 15 s (§3) |
| 401 | error | §2.3 steps 1–3 |
| 403 | error | caller is a relay-tranche node |
| 409 | error | caller not strict (owner or tranche changed): `node identity changed; renew the node certificate`; or (since v0.5.8, from `nodeAuth`) a certificate good for renewing only: `this node certificate is expired or superseded; renew the node certificate` (§2.3) |
| 428 | error `no report on record under this hash; send the report in full` | **new in v0.5.8:** the request carried `report_hash` and the coordinator holds no report of this node under it (§5.10); nothing was recorded |
| 421 | error | `-node-api-mesh-only` and the request did not use the mesh SNI (§2.1) |
| 429 | error `too many requests; try again in <n>s`, header `Retry-After: <n>` | **new in v0.5.7:** the node's `sync` budget is used up (§3.1); answered before the body is read |
| 429 | error `replaced by a newer sync from this node`, header `Retry-After: 1` | **new in v0.5.7:** the same node started another sync while this one was waiting (§5.8) |
| 500 | error | map build or signing failed |
| (TLS failure) | — | presented certificate fails handshake verification (§2.2) |

Since v0.5.8 every answer from step 2 of §5.3 on (400, 403, 428, 200, 204, 500 and the 429 of
§5.8) carries the header `Subspace-Sync-Caps: kem-hash, report-hash` (§5.10).

A non-active (quarantined, disabled, owner-suspended or key-expired) node is **not**
refused: it gets 200 with a map whose `quarantined` is `true` and which has no peers,
relays or tickets (04 §7.3). Its sync still updates its live state, since v0.5.6 without
raising the map version (§5.3 step 7). Whatever it reports, once it holds the map the
coordinator last sent it, such a node's syncs end in 204 until its own map changes or, since
v0.5.7, the lease of that map is half over (§5.9); in v0.5.6 any change of the version by
something else brought it a new map. It is rate limited like any other node (§3.1).

### 5.8 One sync per node (new in v0.5.7)

Source: `syncSlots`, `server/coord/limits.go:70-94,165-171`;
`server/coord/nodeapi.go:213-237,297-302,362-364`; test `TestOneSyncPerNode`,
`server/coord/limits_test.go:151-179`.

The coordinator keeps at most one sync waiting per node id.

- A sync that has passed §5.3 steps 1–7 (not refused, body parsed, report recorded) becomes
  the node's sync. If an earlier sync of the same node is still waiting, the earlier one is
  ended with

  ```
  HTTP 429
  Retry-After: 1
  {"error":"replaced by a newer sync from this node"}
  ```

  and gets no map; none is built for it.
- Order: the newer request's report is recorded (§5.3 step 7) before it ends the earlier
  one, and the earlier request's report was recorded when that request arrived. A request
  that is refused before step 8 (the rate-limit 429, 409, 400, 403, and since v0.5.8 the 428 of
  an unknown report hash) ends nothing.
- The earlier request notices at the places it can wait or start work: in the start hold
  (since v0.5.8), while held back by the pacing of §5.4, right before it builds a map, and in
  the wait for a change or the deadline. A request that has started to build a map when the newer one arrives finishes
  that step: it ends with 200 if the map is sent, and with this 429 once it goes back to
  waiting.
- The replaced request has spent its `sync` token (§3.1) like any other.
- This 429 and the rate-limit 429 of §3.1 differ in the message and nothing else a client
  should rely on (a rate-limit 429 can carry `Retry-After: 1` too). Clients MUST treat both
  as transient errors and branch on the status (§3).
- The state is in memory, one entry per node with a sync in progress, and is removed when
  that sync ends. Syncs of different nodes never end each other.

Up to v0.5.6 a node could have any number of syncs waiting; each waited on its own and each
was sent a map when the version changed.

**What this asks of a client.** A client MUST NOT keep more than one sync outstanding for
one node identity: every request but the newest is answered 429. The v0.5.8 client has one
sync loop per tunnel session and sends its next sync only after the previous one returned
or was cancelled by the client itself (§6.1, §6.5), as every client since v0.2.0 does, so it
does not meet this 429 in normal operation; when it does, it backs off like on any error
(§6.1). **Interop note:** two
processes that use the same node identity (a copied state directory) replace each other's
sync in turn; each sees 429, backs off and syncs again (derived from the two loops, not
observed).

A coordinator MAY allow concurrent syncs of one node, as coordinators up to v0.5.6 did.

**Gate polls (new in v0.5.8).** `POST /api/v1/node/gate` with a `known_version` and
`lease_expires` is a long-poll too, and the same rule holds for it with its own slots: a
newer poll of the same gate node ends a waiting one with **429**
`{"error":"replaced by a newer poll from this node"}` and `Retry-After: 1`
(`server/coord/gate.go:86-91,124-128`; 11).

### 5.9 Maps that change nothing are not sent; leases are refreshed (new in v0.5.7)

Source: `sentMaps`, `mapDigest`, `server/coord/limits.go:96-163`;
`server/coord/nodeapi.go:259-353`; tests `TestSyncSkipsUnchangedMaps`,
`server/coord/limits_test.go:453-498`, and (v0.5.8) `TestSyncResendLimit`, `TestStartHold`,
`server/coord/sync_test.go:159-307`.

The map version counts every change in the mesh (§5.5), and up to v0.5.6 every waiting node
was sent a newly signed map for each one, whether or not its own map had changed. Since v0.5.7
the coordinator sends a node a map only when the map says something new to that node, when the
node's lease needs renewing, or when the node does not hold the map it was last sent.

**The record.** For each node id the coordinator remembers, in memory, what it needs about
the map it last sent that node in answer to a sync: its `version`, a **digest** of its
content and its `lease_expires`, and since v0.5.8 when it was sent, whether it was a resend of
the same map (below), the node ids of its peers (whose ML-KEM keys the node then holds, §5.10)
and whether it named any key by hash (`server/coord/limits.go:106-120`). The record is written
when the 200 is sent, whether or not the node receives or applies the map. It is lost when the
coordinator restarts.

**The digest** *(informative; it never leaves the coordinator)* is SHA-256 over the Go
`encoding/json` encoding of the `NetMap` (04 §8) with `version` set to 0, `issued` and
`lease_expires` set to the zero time and `tickets` and `relay_tickets` left out, followed (since
v0.5.8) by the destination sets the tickets will carry: the number of WireGuard keys of the
map-wide bundle as a 4-byte big-endian integer and the keys, then for each relay bundle the
relay's node id, a 0 byte, its count and its keys. The map is digested as built, with every
peer's ML-KEM key named by hash (§5.10), so whether keys are then sent in full or by hash does
not change it. It covers everything else in the map: `mesh_domain`, `self` (so also
`public_addr` and `key_expires_at`), `peers` with their candidates, ports, versions and (v0.5.8)
`instance`, `inbound`, `dns`, `search_domains`, `dns_upstreams`, `revoked_serials`,
`quarantined`, `relays` (with `serves`) and `mesh_ranges`. Tickets name the node's peer set
under the map's own times (04 §7.2); since v0.5.8 a relay's bundle lists only the peers that
relay serves, which the destination sets cover.

**The decision.** With the terms of §5.4, evaluated when the request arrives and again at
every wake-up:

- *holds*: there is a record for the node and its `version` equals the request's
  `known_version`. The coordinator then takes the node to hold the map it last sent.
- *stale*: *holds*, and the recorded `lease_expires` is 12 h or less away
  (`NetMapLeaseValid / 2`), i.e. half or more of the lease has run.
- *lost* (**new in v0.5.8**): not *holds*; or the request sets `need_kem`; or the recorded map
  named ML-KEM keys by hash and the request does not list `kem-hash` (a daemon put back to a
  build that cannot read hashes). (v0.5.7 had *refresh* = not *holds* or *stale*, with no resend
  limit.)

When the version differs from the one the node is up to date with, or the node is *lost* or
*stale* (and no resend wait is running), the coordinator builds the node's map and compares
its digest with the record:

| | digest equals the recorded one | digest differs, or no record |
|---|---|---|
| *stale* | send (lease refresh) | send |
| *lost* | send once at once; if the recorded map was itself such a resend, send only once `ResendEvery` (1 min) has passed since it was sent, and wait until then (v0.5.8) | send |
| neither | send nothing, take the node as up to date with this version, and wait | send |

When the version equals the one the node is up to date with and the node is neither *lost*
nor *stale*, nothing is built: the request waits.

"The version the node is up to date with" starts as `known_version` and moves on, within
one request only, each time a version is found to change nothing for the node. The next
request starts again from its own `known_version`.

**What a client sees, and MUST tolerate:**

1. *Fewer maps.* A sync that a coordinator up to v0.5.6 would have answered with a map whose
   content was unchanged now runs to the deadline and ends in 204. 204 says nothing about
   the coordinator's version (§5.4).
2. *Versions that skip.* The `version` of the next map a node receives can be any amount
   above the one it holds. (Versions are mesh-global, so this was already possible.)
3. *A map with the version it already holds.* When the lease is refreshed and the version
   has not moved since the node's map was sent, the new map has the same `version`, a later
   `issued` and `lease_expires`, and new tickets. A client MUST accept it; clients order
   maps by `issued`, never by `version` (§5.6 step 5, 04 §10.1; a v0.2.x client applies any
   verified map).
4. *A map that says nothing new.* On a refresh, and whenever the coordinator has no usable
   record: after a coordinator restart every node is sent one map on its first sync (since
   v0.5.8 after the 5 s start hold if it reports a map, §5.4); a node that reports
   `known_version: 0` (no map, a lease that ran out, §6.3) is sent one at once; so is a node
   whose `known_version` is not the recorded version, for example because the last map sent
   was lost on the way, failed verification or was refused as older (§5.6). Up to v0.5.7 such
   a node was sent one on every sync until it reported the version it was sent; **since
   v0.5.8** it is sent the same map once at once and then at most once a minute (the resend
   limit, §5.4), while a map whose content changed still goes at once. A v0.5.8 node that asks
   with `need_kem` is in the same position (§5.10).
5. *After its own restart.* A client that starts from a persisted map whose lease is still
   valid reports that map's version (§6.2). If that is the map the coordinator last sent
   it, the node holds it in the coordinator's eyes and gets a map only when something
   changes for it or the lease is half over.

Because the coordinator relies on it, a client MUST report as `known_version` the `version`
of the map it currently applies, or 0 when it applies none (§5.1), and MUST NOT report the
version of a map it received but did not apply.

**When the lease is refreshed.** There is no timer for it: the test is made when a sync
arrives and at every wake-up. A waiting sync ends at most 55 s after it arrived and the
client then asks again, so a node that keeps syncing is sent its map again within about a
minute after half the lease has run, which is about every 12 h in a mesh where nothing
changes for it. Up to v0.5.6 nothing renewed a lease in such a mesh (§5.5).

**Requirements on a coordinator.** A coordinator MAY send every version to every node, as
coordinators up to v0.5.6 did. One that withholds maps MUST still send a node a map

- whenever the map it would build differs from the one the node holds in anything but
  `version`, `issued`, `lease_expires` and the signatures and times of `tickets` and
  `relay_tickets`;
- whenever it cannot establish which map the node holds: at the least when `known_version`
  is 0, when it is not the version of the map the coordinator last sent that node, and
  after the coordinator's own restart (it MAY then bound how often it sends the same map
  again, as v0.5.8 does, to once a minute after one immediate resend);
- whenever a client that lists `kem-hash` sets `need_kem` (§5.10), subject to the same bound;
- before the lease of the map the node holds runs out (§5.5).

**Interop note (mixed versions).** Clients up to v0.5.7 need nothing new for a v0.5.8
coordinator: items 1–5 are all within what their sync loop already handles (204, any
`version`, the `issued` order). A client up to v0.5.7 that keeps refusing a map (one older
than the one it holds, §6.1) is sent it once a minute instead of on every sync. A v0.5.7 or
v0.5.8 client with a coordinator up to v0.5.6 is sent a map for every version and gets no lease
refresh, as before; a v0.5.8 client with a v0.5.7 coordinator gets maps as in v0.5.7 (no start
hold, no resend limit, every ML-KEM key in full).

### 5.10 Sync capabilities: ML-KEM keys and reports by hash (new in v0.5.8)

Source: `core/api/api.go:135-231`; coordinator `server/coord/nodeapi.go:167-206,259-275,
331-349`, `fillKEM` at `server/coord/netmap.go:53-70`, `server/coord/coord.go:532-554`; client
`SyncReport` and `KEMKeys`, `client/control/control.go:265-379`; tests `TestMLKEMKeysByHash`,
`TestSyncReportByHash`, `server/coord/synccaps_test.go:50-320`, and `TestSyncReport`,
`TestKEMKeys`, `client/control/sync_test.go:47-283`. Findings G2 and G5 (an idle mesh's traffic
was mostly ML-KEM keys repeated in every map and the same report sent every 55 s).

Both features are optional and negotiated: a coordinator uses one only with a client that
lists it in `SyncRequest.caps`, and a client uses `report-hash` only with a coordinator that
lists it in the response header. Neither changes anything for clients or coordinators up to
v0.5.7. An independent client MAY implement neither, one, or both.

**Advertising.** A v0.5.8 coordinator sets the response header

```
Subspace-Sync-Caps: kem-hash, report-hash
```

on every answer to a sync from §5.3 step 2 on (`api.HeaderSyncCaps`). The value is a
comma-separated list; a reader MUST split every header line of that name on `,` and trim
spaces (`api.HasCap`, `core/api/api.go:183-194`), and MUST ignore names it does not know. A
client lists what it understands in `caps` (an array of strings, in any order; the v0.5.8
client sends `["kem-hash","report-hash"]`). Coordinators up to v0.5.7 send no such header and
ignore `caps`, `report_hash`, `need_kem` and `instance`.

#### 5.10.1 `kem-hash`: ML-KEM keys named by hash

A node's ML-KEM-768 key (1184 bytes, 04) never changes for a node id. With this capability the
coordinator sends each peer's key in full once and names it afterwards by its hash:

- A `Peer` then carries `mlkem_static_sha256` (32 bytes, standard padded base64) =
  SHA-256 over the 1184 raw key bytes (`api.KEMHash`, `core/api/api.go:206-212`), **instead of**
  `mlkem_static_pubkey`, which is then absent (since v0.5.8 it is `omitempty`). An entry never
  carries both.
- *When (coordinator).* A peer's key is named by hash exactly when the request lists
  `kem-hash`, does not set `need_kem`, the node *holds* the map it was last sent (§5.9: its
  `known_version` is that map's version), and the peer was among that map's peers
  (`server/coord/nodeapi.go:331-337`). Every other key goes in full: to a client that does not
  list `kem-hash` (every client up to v0.5.7) all keys always go in full, as before; so they do
  in the first map after a coordinator restart and whenever the node does not hold the map it
  was last sent.
- *What the client MUST do.* After verifying a map (§5.6 steps 1–5), fill every key named by
  hash from the keys it keeps by node id, using a kept key only if its SHA-256 equals the hash
  (`NetMap.ResolveKEM`, `core/api/api.go:213-231`). If any peer is left without a key, it MUST
  NOT apply or store the map: it keeps the map it holds and syncs again at once with
  `need_kem: true` and the `known_version` of the map it actually holds; the coordinator then
  sends every key in full (subject to the resend limit of §5.4 when that map is unchanged). A
  map that still names a key it cannot resolve, after `need_kem`, is an error (the v0.5.8
  client records it and backs off, §6.1).
- *Keeping keys.* A client that lists `kem-hash` MUST keep the keys of the peers of the map it
  applies, keyed by node id, and MUST persist them with the stored map if it stores the
  signed map (a stored map may name keys by hash; §6.2). The v0.5.8 client keeps, after each
  map it takes in full, the keys of exactly that map's peers (`KEMKeys.Resolve`,
  `client/control/control.go:351-368`), and stores them in its state as `kem_keys` (12).
- *Downgrade.* If the map last sent named any key by hash and the node's next request does not
  list `kem-hash` (a daemon put back to an older build), the coordinator treats the node as not
  holding its map and sends the keys in full (*lost*, §5.9).

#### 5.10.2 `report-hash`: the report by its digest

**The digest** (`api.ReportDigest`, `core/api/api.go:196-204`) of a request is

```
SHA-256( JSON(request with known_version = 0, report_hash absent, need_kem absent) )
```

where JSON is Go `encoding/json`'s encoding of `SyncRequest` (§5.1): no whitespace; members in
this order, each written as in §1 and omitted where §5.1 says omitempty and the value is empty
(0, `""`, `false`, an empty or absent array): `known_version` (always, here `0`), `endpoints`,
`wg_port` (always), `pq_port` (always), `ssh_port`, `observed` (each element
`{"peer":…,"addr":…}`), `mapped`, `nat`, `client_version` (always), `ssh_host_legacy`,
`datapath` (always), `os` (always), `arch` (always), `caps`, `instance`. Addresses are written
in their canonical text (`netip` `String()`: IPv4 dotted quad; IPv6 lower-case RFC 5952 in
brackets; `::ffff:a.b.c.d` stays as such), arrays in the order sent, strings with Go's escaping
(the values a client sends are plain ASCII without `<`, `>` or `&`, which Go would escape as
`\u003c`, `\u003e`, `\u0026`). `caps` and `instance` are part of the report, so a report sent
with other capabilities or another session token has another digest. Example: the digest of
the §5.1 example request is SHA-256 of

```
{"known_version":0,"endpoints":["192.168.1.20:51820","[2001:db8::20]:51820"],"wg_port":51820,"pq_port":51821,"ssh_port":41822,"observed":[{"peer":"k2v6xq4m7b3nqz5wfh2c8r1t9y","addr":"198.51.100.20:51820"}],"client_version":"v0.5.8","datapath":"kernel","os":"linux","arch":"arm64","caps":["kem-hash","report-hash"],"instance":"3f9a1c07d2b4e815"}
```

that is `78360b65a98c0ab84a428e3611b9f7a0d6bcf5a67d32ce9472f1f1cdd334b011`, sent as
`"report_hash":"eDYLZamMCrhKQo42Ebn3oNa89aZ9Ms6UcvHxzdM0sBE="` (checked against `api.ReportDigest` at f90ed2f).

The coordinator computes the digest over its own re-encoding of the full request it decoded
(`server/coord/nodeapi.go:205`), so fields it does not know are not covered and a client MUST
compute it over the canonical encoding of exactly the values it sent.

**The coordinator** keeps, per node, the last full report and its digest (§5.3 step 5). A
request with a non-empty `report_hash` stands for that report: if the hash equals the kept
digest the kept report is used (with `last_seen` and `public` from this request), otherwise
the answer is **428** `{"error":"no report on record under this hash; send the report in full"}`
(`api.SyncReportNeeded`). The kept reports are in memory and lost on a restart, so the first
hash after a restart gets 428. The coordinator reads `known_version`, `caps` and `need_kem` from
a hash request and nothing else of the report; it does not require `report-hash` in `caps`.

**The client** (normative where marked; v0.5.8 behaviour in `SyncReport`):

- A client MUST send a report by hash only when (a) its previous sync was answered **200 or
  204** by a coordinator whose answer listed `report-hash` in `Subspace-Sync-Caps`, and (b) the
  report it would send now has the same digest as the report of that previous sync. After
  any other outcome (an error, a 4xx or 5xx, a cancelled request, a new connection or client)
  the next report goes in full. Reason: a coordinator up to v0.5.7 ignores `report_hash` and
  would take a hash-only request for a report with nothing in it (no endpoints, ports 0), and
  after a failure the coordinator may have been restarted or replaced by an older version.
- A hash request carries `known_version`, `caps`, `report_hash` and, where needed,
  `need_kem`; the report fields are left empty (the v0.5.8 client's request also carries the
  non-omitempty fields with zero values, which the coordinator ignores).
- On **428** the client MUST repeat the request at once with the report in full. The v0.5.8
  client does so within the same call; if hash requests are answered 428 twice in a row, it
  sends full reports for 15 min, then for 15 min more each further time (capped at 16 × 15
  min), in case the coordinator computes the digest differently
  (`client/control/control.go:284-323`, `hashRetry` at `client/control/control.go:48-51`).
- 428 on sync is new: clients that never send `report_hash` never see it.

**Interop note (mixed versions).** A v0.5.8 client and a v0.5.7 coordinator: no header, so the
client sends every report in full and every key arrives in full. A v0.5.7 client and a v0.5.8
coordinator: no `caps`, so the coordinator sends keys in full and never sees a hash; the
response header is ignored. A coordinator that is replaced by an older version between two
syncs is caught by the rule above (the failed or unadvertised sync makes the next report go
in full). The one window left is a coordinator downgraded between a sync it answered with the
header and the next sync, on the same connection: the v0.5.8 client then sends a hash the old
coordinator reads as an empty report, until its next answer (without the header) makes the
client send in full again.

#### 5.10.3 `instance`: the restart token

`instance` (§5.1) is not a capability; a coordinator up to v0.5.7 ignores it. A v0.5.8
coordinator keeps it as live state (a change counts as a change, §5.3 step 7) and puts it into
the map entries of the peers that may open connections to the node (`Peer.instance`, 04), whose
clients then re-key with the node at once when it changes. A client SHOULD send a new random
token each time its tunnel comes up and the same one on every sync of that session. How peers
use it, and the reduced peer entries it enables, are specified in 04.

---

## 6. Client sync loop (normative for interop where marked)

Source: `syncLoop`, `client/daemon/sync.go:174-310`; `takeMap`,
`client/daemon/sync.go:312-354`; `SyncReport`, `client/control/control.go:265-323`.

### 6.1 Loop

v0.5.8 (**changed in v0.5.8**; findings #93, #126):

```
wait := 0, backoff := 0, reject := 0, again := false, need_kem := false
failed: backoff := min(max(2·backoff, 1 s), 60 s); wait := backoff
while the session runs:
    sleep wait (cut short when a re-poll is requested, §6.5); wait := 0
    wait for a renewal in progress to finish (§7.1); take the current control client
    known := current map's version, or 0 if none
    POST /api/v1/node/sync {known_version: known, need_kem, report or report_hash (§5.10), ...}
         (cancelled when a re-poll is requested, §6.5)
    cancelled for a re-poll → loop at once
    200 → verify (§5.6 steps 1–4) and check order (step 5):
              failure or older map → record error; failed
          keys named by hash and not held (step 6):
              need_kem already set → record error; failed
              otherwise need_kem := true (next sync at once, keeping the map held)
          otherwise apply (04 §11, §12), persist the SignedNetMap and the ML-KEM keys;
              need_kem := false; backoff := 0, reject := 0
    204 → clear the error; answered within 5 s → failed; otherwise backoff := 0
    409 → renew (§7.1) with this client, unless another renewal already replaced it;
          on failure record "the coordinator wants the node certificate renewed, and the
          renewal failed: ..."; failed
    401 → fail closed: apply the closed map with lease_expires = now (§6.3);
          make a new control client from the certificate in the state;
          if that certificate is not the one refused and the previous 401 was not already
              retried this way → again := true, next sync at once
          otherwise again := false; reject := min(max(2·reject, 30 s), 15 min);
              wait := reject; record "the coordinator refuses this node's certificate ..."
    428 → handled inside the control client: the request is repeated at once in full (§5.10.2)
    anything else (network error, TLS failure, 400, 403, 421, 429, 500, answer over 64 MiB) →
          record error; failed
    if less than 1 s has passed since this sync started and it was not cancelled for a
          re-poll → wait := max(wait, the rest of that 1 s)
```

- A client MUST fail closed on 401 (remove all peers and stop using relays). It MUST NOT
  keep polling with the rejected certificate in a tight loop. **Changed in v0.5.8:** the v0.5.8
  client then keeps syncing, after 30 s doubling to 15 min (at once, once, if a renewal
  finished meanwhile and the state holds another certificate), so a node comes back by itself
  once the cause is put right on the coordinator (a lost renewal answer, a restore from backup;
  §2.3). Up to v0.5.7 the client stopped the sync loop at the first 401 and only a daemon
  restart started it again. A client SHOULD keep trying after a 401 at such a low rate.
- A client MUST back off exponentially on errors; v0.5.8 uses 1 s doubling to a cap of
  60 s, no jitter.
- After 200 or 204 the next poll starts immediately, but **since v0.5.8** no sooner than 1 s
  after the previous one started, and a 204 that comes back within 5 s is treated like a
  failure (a coordinator that answers 204 at once made the loop spin, finding #126). The
  client sends one sync at a time (§5.8).
- **409 on any call (v0.5.8).** The client answers a 409 from any coordinator call by renewing
  and then repeating the call once (`call`, `client/daemon/sync.go:464-492`), since v0.5.8's
  coordinator answers 409 for a certificate that is good for renewing only (§2.3).
- **429 on sync (new from a v0.5.7 coordinator).** The client's loop has no case of its own
  for 429: the rate-limit 429 (§3.1) and the 429 of a replaced sync (§5.8) both fall under
  "anything else". The client records `sync: coordinator: <error text> (HTTP 429)`, waits
  `backoff` and doubles it up to 60 s; the next 200 or 204 resets it. It does not read
  `Retry-After` and keeps the map it has. Clients back to v0.2.0 have the same branch and do
  the same. A client MUST treat 429 on sync as a transient error, keep applying its current map
  until that map's lease ends, and try again after a delay; it SHOULD wait at least
  `Retry-After` seconds.

**Up to v0.5.7** the loop was:

```
backoff := 1 s
while running:
    POST /api/v1/node/sync {known_version: known, ...}  (cancellable, see 6.5)
    200 → verify and check order; on failure: record error, sleep backoff,
              backoff := min(2·backoff, 60 s)   (new in v0.4.0; earlier: loop at once)
          otherwise backoff := 1 s; apply, persist the SignedNetMap; loop at once
    204 → backoff := 1 s, loop at once
    409 → renew; on success loop at once; on failure record the error, sleep backoff,
          backoff := min(2·backoff, 60 s)   (new in v0.4.1)
    401 → fail closed (§6.3); STOP the sync loop
    anything else → record error, sleep backoff, backoff := min(2·backoff, 60 s)
```

**Interop notes (older client quirks):**

- On 409 followed by a failing renewal (e.g. 403 because the node is also not active, or 429
  from the renewal rate limit, §3.1), clients since v0.4.1 back off (1 s doubling to 60 s).
  v0.4.0 and earlier clients re-poll immediately, a tight 409/renew loop until the
  condition changes; a coordinator SHOULD tolerate it. Up to v0.5.6 sync 409s were not rate
  limited. Since v0.5.7 each of those syncs takes a `sync` token before the 409 (§3.1), so
  past 100 requests the loop gets 429 instead, which those clients back off on. (The renew-only
  409 of §2.3 comes from `nodeAuth` and takes no token.)
- A v0.5.7 client meets a v0.5.8 coordinator's renew-only 409 after a rename (its certificate
  is retired at once; a v0.5.7 coordinator answered such a node 200 until it renewed), and
  where it used to meet 401 or a failed handshake: with a superseded certificate after the
  new one was used, and with a certificate expired by up to 30 days (it then also passes the
  handshake). A renewal whose answer it lost no longer locks it out: the certificate it asked
  with stays current, and asking again returns the same chain (§7). It answers a 409 on sync by
  renewing, as before; its other calls (service, SSH and gate) report a 409 as an error, and
  the next sync puts it right.
- On a map that fails verification, or a correctly signed map that is *older* than the
  applied one (§5.6 step 5), v0.3.x clients re-polled immediately with the same
  `known_version`, so the coordinator answered at once again: a tight loop (bounded since
  v0.5.2 by the map pacing of §5.4, since v0.5.7 by the `sync` budget of §3.1, and since
  v0.5.8 by the resend limit of §5.4). **Clients since v0.4.0 apply the error backoff (1 s
  doubling to 60 s) to both.** A v0.5.7 coordinator sends the map again on each of these
  syncs, because the node does not report the version it was last sent; a v0.5.8 coordinator
  sends it once at once and then once a minute (§5.9). The older-map case arises when the
  coordinator's clock went backwards (e.g. restarted with a wrong clock, or a replacement
  coordinator restored on a host whose clock is behind): every node holding a map `issued`
  later than the coordinator's current time refuses each new map until the coordinator's clock
  passes that `issued` or the node's lease expires (≤ 24 h; the closed map of
  §6.3 has a zero `issued`, so the next map is accepted). Coordinators MUST keep `issued`
  monotonic across restarts in practice (a correct clock suffices); v0.2.x clients are
  unaffected. A clock that ran *ahead* and was corrected is recovered from at once by clients
  since v0.4.0 (§5.6 step 5 exception); v0.3.x clients wait until the future time arrives.
- A 421 from a `-node-api-mesh-only` coordinator (only possible for clients that do not send
  the mesh SNI, i.e. v0.2.x) is retried with the error backoff forever.

### 6.2 Persistence and restart

- After applying a verified map the client persists the `SignedNetMap` (not the decoded
  map) in its state file, and since v0.5.8 next to it the ML-KEM keys of the map's peers by
  node id, because the stored signed map may name keys by hash (§5.10.1)
  (`client/daemon/sync.go:342-345`; layout in 12).
- When the tunnel comes up, the client re-verifies the persisted map against the pinned
  key and applies it immediately, before contacting the coordinator
  (`applyStored`, `client/daemon/daemon.go:551-582`, called from
  `client/daemon/wiring.go:231`). (This path does not re-check `self.node_id`.) **New in
  v0.5.8:** if the stored map names a key by hash that is not stored with it, it is treated
  as if its lease were over (below), so the first sync reports version 0 and gets every key.
  - **If its lease has not expired**, the map is applied as it is; its version becomes the
    first `known_version` and its `issued` the floor for §5.6 step 5.
  - **If its lease is over (new in v0.5.7)**, the closed map made from it is applied (§6.3,
    04 §10.2): the node has its mesh address, the mesh ranges and the mesh domain from the
    start, and no peers. The first `known_version` is then 0 and any map is accepted. Up to v0.5.6 a
    persisted map whose lease was over was not applied at all: the session started with no
    map, and so without the mesh address a map brings, until the first sync answered.

### 6.3 Lease enforcement (fail closed)

- `lease_expires` = `issued` + `NetMapLeaseValid` (24 h) (`core/api/api.go:49`,
  `server/coord/netmap.go:134`).
- A client MUST NOT configure peers, relays or tickets from a map whose `lease_expires` is
  not in the future at apply time, and MUST remove all peers once the lease of the applied
  map passes (`client/daemon/apply.go:172-196`, `client/daemon/maintain.go:76-79`).
  **Changed in v0.5.8:** the lease is over when the wall clock reaches `lease_expires` **or**
  when as much time as the lease had left on arrival has passed on the monotonic clock,
  whichever is first (`leaseValidLocked`, `client/daemon/apply.go:183-192`), so setting the
  clock back no longer extends a lease (finding #126).
- **Failing closed (changed in v0.5.7).** A v0.5.7 or v0.5.8 client that fails closed applies a
  **closed map** made from the map it holds (`closedMap`, `client/daemon/daemon.go:736-748`).
  Its fields and what applying it does to peers, routes, the inbound filter and DNS are
  specified in 04 §10.2. For the sync loop what matters is: it keeps the held map's `self`,
  mesh domain, search domains, DNS upstreams and `mesh_ranges`, has no peers, rules, records,
  relays or tickets, and has `version` 0 and a zero `issued`. It is applied in three
  situations:
  1. *The lease of the applied map has passed.* **Since v0.5.8** the maintenance loop sleeps
     until the lease's end and acts then (at most an hour between looks; also at once on a
     wake from sleep or a network change), once per map (`expireLease`,
     `client/daemon/apply.go:168-181`, `client/daemon/maintain.go:47-144`); v0.5.7 checked
     every **30 s** and acted when the applied map still had peers or DNS records (up to
     v0.5.6: only when it had peers). The closed map keeps the old `lease_expires`.
  2. *A sync is answered 401* (§6.1): `lease_expires` is the current time
     (`failClosed`, `client/daemon/apply.go:157-166`).
  3. *The tunnel starts from a persisted map whose lease is over* (§6.2): the old
     `lease_expires`.

  Consequences that are part of the observable contract of this chapter:
  - the next poll sends `known_version: 0`, so any reachable coordinator answers with a
    fresh map immediately (in situation 1 after the currently outstanding poll returns,
    ≤ 55 s; in situation 2 the next poll comes after the 401 wait of §6.1, and up to v0.5.7
    there was no next poll);
  - the zero `issued` means the next verified map is accepted whatever its `issued`
    (§5.6 step 5).

  What a node's own traffic and names do meanwhile (mesh addresses stay routed to the mesh
  interface and are dropped there, names under the mesh domain answer NXDOMAIN) is in
  04 §10.2, §11.1 and §14.4 and in 05.
- **Interop note (clients up to v0.5.6):** their replacement map was
  `{self: <old self>, lease_expires: <old lease>}` on lease expiry and `{lease_expires: now}`
  on 401, both with an empty `mesh_domain` and no `mesh_ranges`, and a persisted map whose
  lease was over was not applied at start. Toward the coordinator they behave the same:
  `known_version: 0` on the next poll. What differed on the node (routes removed with the
  peers, mesh DNS still answering from the last map's records) is in 04 §10.2.
- **Interop note (how often this happens):** with a v0.5.7 or v0.5.8 coordinator a node that can
  reach the coordinator does not get to situation 1, because its lease is refreshed at half
  time (§5.5). With a coordinator up to v0.5.6 it happens after 24 h without a version
  change, and the next sync restores the map.

### 6.4 Timeouts (v0.5.8 client)

| Call | Timeout | Source |
|---|---|---|
| any request: total (`http.Client.Timeout`) | 75 s (`DefaultLongPoll` + 20 s) | `client/control/control.go:138` |
| response headers (`ResponseHeaderTimeout`) | 70 s (`DefaultLongPoll` + 15 s) | `client/control/control.go:136` |
| TCP connect / TLS handshake (**new in v0.5.8**) | 30 s / 15 s | `client/control/control.go:132,135` |
| idle keep-alive connection | 90 s | `client/control/control.go:134` |
| HTTP/2 health check (**new in v0.5.8**) | a PING after 60 s with nothing received; the connection is closed if no answer within 10 s | `client/control/control.go:46-47,137` |
| TCP keep-alive (**new in v0.5.8**) | probes after 60 s idle, every 60 s, 3 probes (Go's default was 15 s) | `client/control/control.go:38,132-133` |
| `enroll/start` | 15 s | `client/daemon/daemon.go:1030` |
| `enroll/poll` | until `expires_at` of the enrollment, every `interval` s (min 1) | `client/daemon/daemon.go:1109-1112` |
| `service-cert`, `ssh-cert`, `ssh-host-cert` | 20 s | `client/daemon/daemon.go:1437,1488,1503` |
| `gate` | 20 s for a request without a version; 75 s for a long-poll (v0.5.8, 11) | `client/daemon/gate.go:17-22` |
| `renew` | 45 s (**new in v0.5.8**) | `client/daemon/sync.go:43,404-406` |
| `sync` | no extra deadline (75 s total) | — |
| `release` | 5 min context, capped by the 75 s client timeout | `client/daemon/update.go:49` |
| release file download | **since v0.5.8** the caller's context (5 min for `subspace update`), or 30 min if it has none; no 75 s cap (up to v0.5.7 capped at 75 s) | `client/control/control.go:59-61,479-495` |

A coordinator MUST answer a sync within 70 s of receiving the request headers (55 s
long-poll plus build time). The relay's coordinator client uses the same total and
response-header timeouts (`relay/coordclient/coordclient.go:109-114`).

### 6.5 Early re-poll

The client cancels the outstanding sync request and immediately sends a new one when
(`poke(s.resync)`):

- the local managed-sshd port changes, so the new `ssh_port` is reported
  (`client/daemon/daemon.go:928-932`);
- **(new in v0.5.8)** the daemon notices a wake from sleep or a change of its addresses or
  default route: it also makes a new control client first, so the sync goes over a new
  connection (`kick`, `client/daemon/netwatch.go:152-165`);
- **(new in v0.5.8)** a renewal starts: the sync under way is ended and the next one waits
  for the renewal to finish, so no sync goes out with the certificate being replaced
  (`client/daemon/sync.go:389-406`, `syncClient` at `client/daemon/sync.go:130-140`).

The coordinator sees a cancelled request (a closed connection or stream) and must simply
drop it. Since v0.5.7 the new request also ends the old one on the coordinator if that one
is still waiting (§5.8), and both count against the node's `sync` budget (§3.1).

---

## 7. `POST /api/v1/node/renew`

Issues a fresh node identity certificate for the **same identity key** (the public key of
the presented leaf), with the node's *current* owner, tranche and FQDN.

Request: any body; the coordinator does not read it. The v0.5.8 client sends `{}`
(`api.RenewRequest`, `core/api/api.go:531-545`).

**Changed in v0.5.8** (finding #93): a renewal can be asked again and gets the same answer,
the certificate it was asked with keeps working until the new one is used, and certificates
that are expired (by up to 30 days), superseded or retired are accepted for renewing (§2.3).
Processing (`handleRenew`, `server/coord/renew.go:296-432`):

1. `renewAuth` (§2.3: strict **not** required, which is how a transferred or demoted node moves
   into its new identity; certificates good for renewing only are accepted; refused ones get
   401), then the per-node renewal rate limit (§3.1: burst 3, one per hour) → **429**
   `too many requests; try again in <n>s`.
2. **A renewal asked again (new in v0.5.8).** If the node exists and is active, and the
   coordinator's kept answer to the node's last renewal (13: table `renewal`) was asked with
   this same certificate (`from` = the presented serial), and the certificate it issued is
   still the node's current one, unexpired, not retired, and names the node's current owner,
   tranche and FQDN, the answer is **200** with that same `CertResponse` (the same chain, byte
   for byte), without a commit (`renewedAlready`, `server/coord/renew.go:284-294`). A client
   whose renewal answer was lost therefore gets the certificate the coordinator already put on
   record, never a second one. The rate limit of step 1 still applies.
3. **Renewal only when due** (new in v0.3.x): let `fqdn` be the node's current FQDN
   (`""` if the node or its tranche is missing) and `due = leaf.NotAfter − 3.5 days` (half of
   the 7-day `LeafLifetime`). If the caller is strict **and** the presented leaf has exactly one
   DNS SAN equal to `fqdn` **and** (since v0.5.8) it is the node's current certificate and not
   retired, **and** `now < due` → **429** with header
   `Retry-After: <whole seconds until due, + 1>` and
   `{"error":"the node certificate is not due for renewal until <due, RFC 3339 UTC>"}`; no
   commit. A non-strict caller (transfer, demotion), a renamed node (SAN ≠ current FQDN), and
   since v0.5.8 a caller presenting any other of its certificates (previous, retired, expired)
   may renew at any time.
4. In one store transaction (audit action `node.renew`, or **`node.renew.adopt`** when the
   certificate is adopted, below; actor `{user: owner id, host: "node:<node id>"}`):
   1. load the node and its tranche; if missing → **403** `{"error":"node not found"}`;
   2. if the node is not active (§2.3) → **403** `{"error":"node is not active"}`;
   3. (new in v0.5.8) judge the certificate's standing again on the record as it is now
      (§2.3 step 3); refused → **403** `{"error":"node certificate revoked or superseded"}`;
   4. (new in v0.5.8) if step 2's conditions now hold (a concurrent renewal with the same
      certificate committed first), answer with that kept chain and issue nothing;
   5. drop expired entries from `node_certs`, `service_certs` and `revoked_certs`, and the
      previous certificate once it is more than 30 days past its end;
   6. (new in v0.5.8) if the certificate is *adopted* (the store was restored from a backup at
      most 7 days ago and the certificate is newer than the one on record, §2.3 step 3), add
      it to `node_certs`, so it is revoked with the node's others later; the coordinator logs
      `adopted a node certificate issued after the restored backup`;
   7. if the caller is **not strict**, or (new in v0.4.1) the presented leaf's SAN is not the
      node's current FQDN (a renamed node), retire what was issued for the old identity or name:
      every unexpired certificate on record for the node (since v0.5.8 also every superseded
      node certificate in `node_certs` and the previous one; the presented leaf's NotAfter
      stands in for an unknown current NotAfter) moves to `revoked_certs` and the service
      certificates are cleared (13 §13.2.8), so they appear in `revoked_serials` until they
      expire (`RetireCerts`, `core/model/model.go:451-466`). After a rename, those certificates
      name an FQDN that another node may later take. (Since v0.5.8 `hyperspace node rename`,
      `demote` and `transfer` already do this when they make the change, 13.)
   8. (new in v0.5.8) if the node already has **12** unexpired node certificates on record →
      **403** `{"error":"the node already holds <n> unexpired node certificates"}`;
   9. issue a node certificate: subject from `(node id, owner id, tranche id)` and the
      current FQDN `<node>.<tranche>.<mesh_domain>`; key = the presented leaf's public key;
      issued by the tranche's current intermediate; validity `now − 5 min` to
      `min(now + 7 days, intermediate NotAfter)` (`server/ca/ca.go:66-67,437-452`; profile in
      01). Any CA error → 403 with its message; (new in v0.5.8) a certificate whose key is not
      the presented one → 403 `the renewed certificate is not for the node's key`;
   10. (new in v0.5.8) record the presented certificate as the node's previous one
       (`prev_cert_serial`, `prev_cert_not_after`) with `prev_cert_until` = its NotAfter if
       the caller is strict, the name is the same, and it is neither retired nor expired, and
       the zero time otherwise (§2.3: it keeps authenticating every call until the new one is
       first used, plus one minute, or is good for renewing only);
   11. store the new serial as `node_cert_serial` and its NotAfter as `node_cert_not_after`,
       add it to `node_certs`, keep the answer (node id, `from` = presented serial, new serial,
       chain, NotAfter, time) as the node's `renewal` row for step 2, deleting other nodes'
       rows whose certificate has expired, and commit. The commit changes the `node` table, so
       it raises the map version and every node's long-poll wakes (§5.4).
   A failure to write the store snapshot after the commit is not an error (13).

Up to v0.5.7 there was no step 2 and no previous certificate: the commit retired the presented
certificate at the coordinator at once (its further requests got 401), and a lost answer locked
the node out.

A plain renewal (strict, same name) does **not** put the superseded certificate into
`revoked_certs`: it stays valid for peers, relays and zeropoint until it expires, and at the
coordinator as described in §2.3. This is deliberate: it has the same key, identity and name
as the new one, so revoking it would protect nothing and would make relays drop the node's
registrations on every renewal. Since v0.5.8 it is on record in `node_certs`, so a later
demotion, transfer, rename or deletion revokes it with the others (finding #49).

Response 200 `CertResponse` (`core/api/api.go:526-529`):

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `cert_chain` | [][]byte | array of base64 DER | `[leaf, intermediate]` |
| `not_after` | time | RFC 3339 | the leaf's NotAfter |

All errors in step 4 are 403 (not 404/500).

### 7.1 Client renewal timing (`client/daemon/maintain.go:12-169`, `client/daemon/sync.go:374-462`)

- A client MUST renew before its leaf expires, and SHOULD NOT ask while more than half of
  the leaf's lifetime remains unless its identity or name changed (§7 step 3). v0.5.8 (like
  v0.2.x) renews when less than **3 days** remain, or at half the leaf's lifetime if that is
  shorter (`renewAt`, `client/daemon/maintain.go:146-169`); with the 7-day lifetime that is
  about 4 days after issue, after the coordinator's 3.5-day "due" point. **Changed in v0.5.8:**
  the maintenance loop sleeps until that moment instead of looking every 30 s, and a failed
  renewal is retried after **1 min, doubling to 1 h** (`renewRetryMin`/`renewRetryMax`,
  `client/daemon/maintain.go:15-22,102-121`); up to v0.5.7 it was retried at every 30 s tick
  (see the §3.1 interop note for 429s).
- **New in v0.4.1:** the client also renews at once when its map's `self.fqdn` is non-empty and
  not among the leaf's DNS SANs (the node was renamed), so the coordinator retires the old-name
  certificates promptly (§7 step 4.7). Since v0.5.8 the coordinator also answers such a node's
  other calls with 409 (§2.3), and a renewal that still leaves the SAN different is an error
  (retried with the backoff above).
- A client also renews on a 409 from sync and, since v0.5.8, from any other call (§6.1).
- **One renewal at a time (new in v0.5.8).** The v0.5.8 client never has two renewals in
  flight (the maintenance loop and the sync loop both renew), ends the outstanding sync before
  renewing, and sends no sync until the renewal is over (§6.5); a caller that waited for
  another's renewal does nothing more. Up to v0.5.7 two renewals could cross, each was issued a
  certificate, and the one saved last could be the one a v0.5.7 coordinator had already
  replaced. A renewal call has a 45 s timeout.
- On success the v0.5.8 client checks that `cert_chain` is non-empty, that `cert_chain[0]`
  parses, that its public key equals the node's identity key (else
  `renewal returned a certificate for another key`, nothing stored) and (new in v0.5.8) that
  it has not expired. It then MUST: replace its stored chain with `cert_chain`, set its stored
  FQDN to the leaf's first DNS SAN (it changes on demotion or rename), persist state **before
  using the new chain** (since v0.5.8: the first use is what retires the old one at a v0.5.8
  coordinator; if saving fails it uses the chain anyway and retries the save after 1 min), and
  use the new chain for all subsequent connections (a new pinned HTTP client). **Since v0.5.6**
  it then makes every relay register again over a new connection before the old one closes
  (07 §11.2), so relays dropping registrations made with a just-retired certificate don't
  interrupt relayed traffic (`client/daemon/sync.go:418-461`).
- The relay daemon's renewal (hourly check, same 3-day threshold, also on a 409 from relay sync)
  is in 08 §4.6 and §9. **Since v0.5.7** after renewing, the relay makes its later requests on
  new connections, opened with the new certificate, and a relay sync answered 401 is tried once
  more on a new connection (`Reconnect`, `relay/coordclient/coordclient.go:45-57`; 08).
  **Interop note:** relays up to v0.5.6 (unchanged from v0.2.x) kept their pooled HTTP/2
  connection, which stays tied to the certificate it was opened with; a v0.5.7 coordinator
  accepted only the newest certificate, so every relay sync after a renewal got 401 until the
  connection or the relay process was replaced (08 §4.6 interop note). A v0.5.8 coordinator
  accepts the old certificate until the new one is first used (§2.3), which such a relay never
  does on that connection, and then answers it 409, on which the relay renews again
  (inferred from the code, not observed).

**Interop note (mixed versions):** v0.2.x clients and relays use the same 3-day threshold, so
the "not due" 429 does not affect them in normal operation. A client that renews earlier (e.g.
on every start) gets 429 until 3.5 days before expiry and must keep using its current
certificate. A v0.5.7 coordinator never tells a renamed node to renew (no 409, 13 §13.6.4); a
v0.5.8 coordinator retires its certificates at the rename and answers 409 on every call but
renew. Clients since v0.4.1 renew at once because their SAN no longer matches, while v0.4.0 and
earlier clients keep the old SAN until their scheduled renewal or, with a v0.5.8 coordinator,
until the first sync 409. A v0.5.8 client with a v0.5.7 coordinator gets none of the v0.5.8
leniency: it avoids the race with its own sync loop itself (one renewal at a time, no sync
during a renewal), but a lost renewal answer still locks it out there (401, which it keeps
retrying, §6.1).

### 7.2 Status summary

| Status | When |
|---|---|
| 200 | renewed, or (since v0.5.8) the same chain again for a renewal asked again (§7 step 2) |
| 401 | §2.3 (certificate refused, or node deleted) |
| 403 | node missing, not active, certificate refused at commit, 12 node certificates on record, or issuance failed |
| 421 | `-node-api-mesh-only` and not under the mesh SNI (§2.1) |
| 429 | rate limit (§3.1) or not due (§7 step 3); `Retry-After` set in both cases |

### 7.3 Expiry and recovery (informative)

**Changed in v0.5.8:** a node whose leaf expired no more than 30 days ago can still complete
the TLS handshake and renew (§2.2, §2.3), provided it is still active; the v0.5.8 client renews
on the 409 its first sync gets. A node whose leaf expired longer ago cannot complete a TLS
handshake and therefore cannot renew; it must be re-enrolled (02). With a v0.5.7 coordinator
any expired leaf meant re-enrollment. A node whose `key_expires_at` passed (90 days for exposed
tranches, 180 days otherwise, `server/coord/netmap.go:393-399`) is not active: it receives
quarantined maps and 403 on renewal until an admin action re-authorizes it (13; since v0.5.8
`hyperspace node reauthorize <node> [-days N]`). After `hyperspace restore` from a backup, nodes
whose certificates are newer than the backup renew by adoption for 7 days (§2.3, 13).

---

## 8. `POST /api/v1/node/service-cert`

Issues a TLS server certificate for `<name>.<node fqdn>` to the calling node only.

Request `ServiceCertRequest` (`core/api/api.go:519-523`):

| JSON | Type | Encoding | Required | Meaning |
|---|---|---|---|---|
| `name` | string | — | yes | one DNS label: 1–63 chars of `a-z`, `0-9`, inner `-`; not reserved (`core/validate/validate.go:26-41`) |
| `public_key` | bytes | base64 of PKIX (SubjectPublicKeyInfo) DER | yes | the service's public key (the v0.5.8 client generates ECDSA P-256) |

Processing (`server/coord/nodeapi.go:435-487`; since v0.5.8 a certificate good for renewing
only gets the 409 of §2.3 first): 429 from the per-node rate limit (§3.1:
burst 10, one per 5 min); 409 if not strict (`node identity changed; renew first`); 400
`malformed request`; 400 with the label error for a bad `name`; 400 `bad public key` if the DER
does not parse; then, in one store transaction (audit action `node.service-cert`, actor
`{user: owner id, host: "node:<node id>"}`): 403 `node is not active`; 403
`relays get no service certificates`; expired entries are dropped from the node's
`service_certs` and `revoked_certs`; 403 `the node already holds 64 unexpired service
certificates` if 64 (`maxServiceCerts`) remain; 403 with the CA's message on issuance failure.
The certificate is issued by the node's tranche intermediate for DNS name
`<name>.<node>.<tranche>.<mesh_domain>`, EKU `serverAuth` only, validity `now − 5 min` to
`min(now + 7 days, intermediate NotAfter)` (`server/ca/ca.go:491-506`).

**Changed in v0.3.x:** issuance is recorded: `{serial, not_after}` is appended to the node's
`service_certs` (13 §13.2.8) and committed. Consequences: the commit raises the map version (every
long-poll wakes, §5.5); while the node is not active, or after a transfer or demotion, the
serial is listed in `revoked_serials` (maps, gate configs, relay syncs) until it expires, and
v0.5.7 and v0.5.8 zeropoint refuse an upstream presenting it (11). v0.2.x issued without a commit and the
certificate could not be revoked.

Response 200: `CertResponse` (§7). The v0.5.8 client checks that the chain is non-empty, that
the leaf parses, has a DNS SAN and carries the key it generated (else `coordinator returned a
certificate for another name or key`) (`client/daemon/daemon.go:1427-1463`). No renewal is
performed by the daemon; callers re-run `subspace cert` (12).

---

## 9. Backward compatibility (v0.1.x, v0.2.x)

- The coordinator never requires any `SyncRequest` field: absent ports are 0, absent
  lists empty, absent `ssh_host_legacy` false, absent `caps`, `report_hash`, `need_kem` and
  `instance` mean what a v0.5.7 client sends. A peer that has not synced since the coordinator
  process started has no live state; it still appears in maps but without `endpoints`, with
  `pq_port` 0 and no `client_version` (04 §7.4). v0.5.7 and v0.5.8 clients send such a peer
  authenticated PQ Inits, as v0.5.4 to v0.5.6 clients do; v0.2.1 – v0.5.3 clients picked
  the v1 exchange, which v0.5.5 removed, and v0.2.0 clients the current one without
  authentication (06 §7.2, §10.1).
- **Changed in v0.5.5:** a client that reports a release below `v0.2.0` in `client_version`
  is still served by the coordinator like any other, but peers on v0.5.5 or later no longer
  establish a PQ PSK with it: clients of that age speak only the removed v1 exchange
  (06 §10.2).
- A v0.2.x–v0.5.8 client tolerates maps from a coordinator that does not send
  `self.public_addr` (v0.1.0): up to v0.5.7 endpoint choice fell back to "first public
  candidate" (v0.5.7: `client/daemon/endpoint_test.go`); v0.5.8 then orders a peer's
  candidates knowing only its subnets and relay-seen mappings (`client/daemon/apply.go:261-275`;
  04 §12.4).
- v0.5.8 adds the optional request fields `caps`, `report_hash`, `need_kem` and `instance`
  (§5.1) and no required one; the response header `Subspace-Sync-Caps` (§5.10); the optional
  map fields of 04 (`mlkem_static_sha256`, `instance`, `relay_tickets`, `serves`); and a
  request body for `gate` (11). Optional fields added since v0.2.x: `fingerprint` (enroll
  start response; since v0.5.7 a client refuses to enroll without it, 02), `ssh_host_legacy`
  (sync request; without effect since v0.5.7, §5.1), `fqdn` (SSH host response),
  `revoked_serials` (gate config, relay sync), and in v0.5.7 `mesh_ranges` in the network map
  (04 §3.1). Statuses added since v0.2.x: 429 (rate limits, renewal not due), 421 (only with
  `-node-api-mesh-only`), 409 `calling node has no mesh address` on `ssh-cert`, in v0.5.7 429
  on `sync`, `gate`, `release` and release files (§3.1) and for a replaced sync (§5.8), and in
  v0.5.8 428 on `sync` (only for a client that sends `report_hash`, §5.10), 409 from
  `nodeAuth` on every call but `renew` (§2.3), 400 for a body slower than 15 s (§3), 204 and
  the replaced-poll 429 on `gate`, and 403 on `enroll/start` for a foreign `Origin`. The
  v0.1.x sources were not examined (Open question 1).
- **v0.5.8 coordinator, clients up to v0.5.7** (the Windows and Android clients built from the
  v0.5.7 contract are in this row). Nothing in their requests changes, and they see no field
  they need to read: without `caps` every ML-KEM key comes in full and no hash is asked of
  them; the `Subspace-Sync-Caps` header is ignored. They negotiate TLS 1.3 (all subspace
  clients do; a third-party client MUST be able to). What changes for them: a certificate that
  is expired by up to 30 days, superseded after the new one was used, or retired by a rename
  gets **409** instead of a failed handshake or 401 (they renew on a sync 409; §2.3, §6.1); a
  lost renewal answer no longer locks them out (§7); a map they keep refusing is resent once a
  minute (§5.9); a coordinator restart holds their first sync up to 5 s (§5.4); the response of
  a sync may be paced more than once (§5.4); more than 64 connections from one address are
  refused (§3); request bodies must arrive within 15 s. Their peers' map entries are the full,
  v0.5.7-style ones for every pair that includes them, unless the operator sets
  `-withhold-from-old-clients` (04), and they get no `instance` for their peers (04).
- **v0.5.8 client, coordinator v0.5.7.** No `Subspace-Sync-Caps` header, so the client sends
  every report in full; the coordinator ignores `caps`, `need_kem` and `instance` and sends
  every key in full, so nothing is resolved by hash. The client avoids crossing renewals
  itself (§7.1), but a lost renewal answer still ends in 401, which it now retries every 30 s
  to 15 min instead of stopping (§6.1). Its peers get no `instance` from such a coordinator,
  so they do not re-key at once when it restarts (04).
- **v0.5.7 coordinator, clients up to v0.5.6** and **v0.5.7 client, coordinator up to
  v0.5.6**: as in the v0.5.7 contract. A **v0.5.8 client needs a v0.5.7 or later coordinator**:
  without `mesh_ranges` it accepts no mesh address for itself or its peers (04 §3.1, §11). Such a coordinator sends fewer maps than v0.5.6 (§5.9),
  can answer 429 on sync, gate and release calls, and drops zoned and mesh addresses (§5.3); a
  coordinator up to v0.5.6 sends a map for every version and no lease refresh, so a client's
  lease runs out in a mesh idle for 24 h (§5.5, §6.3), never answers 429 on sync and sends no
  `mesh_ranges` (04 §3.1). Peers' candidates may then include zoned or mesh addresses, which
  v0.5.7 and later clients discard themselves (04 §12.5).
- **Coordinator first.** v0.2.x clients and relays work with a v0.5.8 coordinator (unless
  `-node-api-mesh-only` is on, §2.1). v0.3.x and later clients and relays need a v0.3.x or
  later coordinator for everything after enrollment (mesh TLS, §2.1). A v0.5.7 coordinator
  cannot open a store a v0.5.8 one has written, nor restore its backups (13), so rolling the
  coordinator back means restoring a backup from before the upgrade.
- A v0.5.8 coordinator stores `client_version`, `datapath` and `instance` only when
  well-formed (§5.3); odd values from third-party clients become `""` (peers then treat the
  version as unknown, 06, and an empty `instance` as no token, 04).

---

## 10. Open questions

1. The exact request/response differences of the live v0.1.0 coordinator and v0.1.x
   clients are not derivable from the v0.5.8 snapshot.
2. (Resolved in v0.4.0.) `revoked_serials` now also lists a **deleted** node's unexpired
   certificates (node and service), kept in `retiredcerts` until they expire (01 §7,
   13 §13.2.15); v0.3.x coordinators left them out.
3. Which public-key algorithms `service-cert` accepts beyond what `x509.ParsePKIXPublicKey`
   parses and the CA can sign is not pinned down here (see 01).
4. The renewal "due" rule (§7 step 3) uses `ca.LeafLifetime / 2` relative to the presented
   leaf's NotAfter. A leaf that was capped by its intermediate's expiry (shorter than 7 days) is
   therefore "due" earlier than half its actual lifetime; whether that is intended is not stated.
   (The v0.5.8 client renews at half a shorter leaf's lifetime, §7.1, which can be before the
   coordinator's due point for such a leaf; it then gets 429 and retries with its backoff.)
5. (New in v0.5.8.) The report digest (§5.10.2) depends on Go's JSON encoding of
   `SyncRequest`, including field order and string escaping; upstream does not state it as a
   wire format. A client that computes it differently is not refused: it gets 428 and sends its
   report in full, which costs bandwidth only.

## 11. Docs vs code

- docs/spec.md §3 "Lifecycle" says suspending a user denylists their node and service
  certificates. v0.5.8 does this through `revoked_serials` (node certificates and unexpired
  service certificates of every inactive node, plus certificates retired by transfer, demotion
  or, since v0.5.8 at once, rename): zeropoint refuses such upstream certificates, relays refuse
  such registrations, and nodes since v0.5.7 refuse relays presenting them. Node certificates
  are also rejected by the coordinator through the §2.3/§2.2 status checks. Since v0.4.0 deleted
  nodes are covered too (Open question 2).
- docs/spec.md §3 says clients that miss an update fail closed once their lease expires;
  v0.5.8 does so. Up to v0.5.6 leases also expired in an idle mesh; since v0.5.7 the
  coordinator refreshes them at half time, as docs/spec.md §0 now says ("The coordinator
  sends a node its map again when the lease it holds is half over"; §5.5, §5.9).
- docs/spec.md does not mention the per-node limits on sync, gate and release calls or the
  one-sync-per-node rule; they are in the code only (§3.1, §5.8). Its §10 states the map
  pacing (one per 3 s, burst 30), the resend limit and the 5 s start hold as built (§5.4).
- docs/spec.md §5 describes the mesh TLS name and `-node-api-mesh-only` as implemented (§2.1).
  It says the mesh certificate is "renewed automatically"; v0.5.8 re-issues it when a third of
  its 30-day lifetime is left, and on every restart.
- docs/spec.md §10 names `report_hash` and the 428 but not how the hash is computed; the
  digest is defined only by `api.ReportDigest` (§5.10.2). It does not say when a client may
  send a hash; `api.HeaderSyncCaps`'s comment and `control.Client.SyncReport` do (after a sync
  answered 200 or 204 with `report-hash` listed), as §5.10.2 states.
- `api.HeaderSyncCaps`'s comment says the coordinator lists its capabilities "on every answer
  to a sync"; the code sets the header only after the strict check, so the 401, the
  rate-limit 429 and the 409s carry none (§5.3 step 2). A client reads it only from 200 and
  204, so this changes nothing.
- docs/spec.md §10 says a renewal asked again with the same certificate returns the same chain
  "for as long as that chain is the node's current certificate". The code also requires the
  node to be active, and the chain to be unexpired, not retired and still naming the node's
  owner, tranche and FQDN (§7 step 2); otherwise a new certificate is issued.
- docs/spec.md §10 "Listeners" says at most 64 connections "per client address". The code
  counts an IPv6 client by its /64, and also caps a /56 at twice, and an IPv6 /48 or IPv4 /24
  at four times, that number (§3).
