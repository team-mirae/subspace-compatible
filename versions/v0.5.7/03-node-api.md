<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 03 — Node API (`/api/v1/...`)

Release: **v0.5.7** (snapshot commit a622154). Copyright (c) 2026, Mirae Research.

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
  (plain `json.Unmarshal`, no `DisallowUnknownFields`) (`server/coord/nodeapi.go:61-67`,
  `client/control/control.go:111`). Implementations MUST ignore unknown fields so that
  later releases can add fields.
- Identifiers: node, user and tranche ids are 26-character lowercase RFC 4648 base32
  strings without padding (16 random bytes) (`server/db/db.go:203-209`). Clients MUST
  treat them as opaque strings.
- Placeholder names: `control_host`, `mesh_domain`, `gate_domain`, `relay_domain` as in
  [00-overview.md](00-overview.md).

---

## 2. Transport

### 2.1 TLS and the coordinator's mesh TLS identity

The node API is served on the same HTTPS listener as the web UI, at `https://control_host/`
(default port 443), under **two server certificates chosen by TLS SNI**
(`server/cmd/hyperspace/main.go:327-393`, `server/coord/meshtls.go`, `core/api/coordtls.go`):

| SNI | Certificate | Used by |
|---|---|---|
| `hyperspace.<mesh_domain>` (case-insensitive; `api.CoordinatorServerName`) | the **mesh TLS certificate**, issued by the mesh root | enrolled v0.3.x nodes and relays |
| anything else (normally `control_host`) | the publicly trusted certificate for `control_host` (ACME or operator-supplied; 01-pki.md) | browsers, enrollment (02 §3.1), v0.2.x nodes and relays |

Coordinator requirements:

- The coordinator MUST offer TLS ≥ 1.2 and ALPN `h2` and `http/1.1`
  (`server/cmd/hyperspace/main.go:346`).
- It MUST answer a ClientHello whose SNI is `hyperspace.<mesh_domain>` with a certificate that
  chains to the mesh root and has DNS SAN `hyperspace.<mesh_domain>` and EKU `serverAuth`. v0.5.7
  issues it directly from the root (chain sent: `[leaf]` only; the root is the client's anchor):
  ECDSA P-256 key generated in memory and never stored, subject `CN=<name>, O=subspace`,
  KeyUsage digitalSignature, validity `now − 5 min` to `min(now + 30 days, root NotAfter)`
  (`server/ca/ca.go:454-488`). It is issued before the listener opens (`hyperspace serve`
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
  and relay runs v0.3.x.

Client requirements:

- **Enrolled** (all endpoints except enrollment and `root.pem`): a node or relay MUST dial
  `control_host` (the `server` URL it enrolled with), send SNI `hyperspace.<mesh_domain>`, and
  verify the server certificate **only** against the mesh root it pinned at enrollment (02 §4.3)
  — never against the system roots or the `--ca` file. `mesh_domain` is taken from the pinned
  root's single permitted DNS name constraint; a root without exactly one fails with
  `api: pinned root is not a subspace root CA (no single permitted mesh domain)`
  (`core/api/coordtls.go:33-64`, `client/control/control.go:61-72`,
  `relay/coordclient/coordclient.go:82-94`). TLS MinVersion 1.2, `ForceAttemptHTTP2: true`
  (`client/control/control.go:79`).
- **Enrollment** and `root.pem`: as 02 §3.1 (system roots plus optional `--ca`, SNI
  `control_host`; `client/control/control.go:42-58`).
- **Map authenticity does not rest on TLS.** Every network map is signed with the coordinator's
  Ed25519 identity key that the node pinned at enrollment (§5.6). The control host's name may
  change without re-enrollment as long as the old URL still reaches the coordinator; its public
  TLS certificate no longer matters to enrolled v0.3.x nodes.

**Interop note (mixed versions):**

- v0.2.x nodes and relays send SNI `control_host` and verify the public certificate, so a
  v0.5.7 coordinator serves them unchanged — unless `-node-api-mesh-only` is set, in which case
  every sync, renewal, certificate, gate, release and relay call of theirs gets 421 (the
  v0.2.x client treats it as an ordinary error and backs off forever; §6.1).
- A v0.5.7 node or relay **cannot use a v0.2.x coordinator's node API**: that coordinator has no
  mesh certificate and answers the mesh SNI with its public certificate, which does not chain to
  the pinned mesh root, so every handshake fails. Upgrade the coordinator before any client or
  relay.

### 2.2 Client certificates (mTLS)

- The coordinator's TLS config MUST use client-auth mode "verify if given" with the
  **mesh root CA** as the only client CA (`server/coord/pem.go:18-21`): the server sends a
  CertificateRequest listing the root's subject, accepts connections without a client
  certificate (browsers, enrollment), and **verifies any certificate that is presented**
  during the handshake.
- A node MUST present its node identity certificate chain `[leaf, tranche intermediate]`
  (exactly the `cert_chain` it received from enrollment or renewal) with its ECDSA P-256
  identity key (`client/daemon/daemon.go:337-353`). The intermediate MUST be sent; the
  server only holds the root. The same client certificate is presented under either SNI
  (§2.1).
- **Interop note:** because verification happens in the TLS handshake, a presented
  certificate that is expired, not yet valid, not chained to the root, or lacks the
  `clientAuth` EKU makes the **handshake fail** (TLS alert, no HTTP response) rather than
  produce a 401. A client whose leaf has expired can therefore not renew; it must
  re-enroll (§7.3).
- Enrollment endpoints and `GET /api/v1/root.pem` are called *without* a client
  certificate (the v0.5.7 client uses a separate, unpinned `control.Client` with no certificate
  for enrollment, `client/daemon/daemon.go:971`).

### 2.3 Node authentication (`nodeAuth`)

Every endpoint marked "node" in §4 runs this check before its handler
(`server/coord/nodeapi.go:128-157`). The coordinator MUST implement it exactly:

1. If the request carries no verified peer certificate → **401** `{"error":"node certificate required"}`.
2. Verify `PeerCertificates[0]` against the root pool with `PeerCertificates[1:]` as
   intermediates, at the coordinator's current time, requiring EKU `clientAuth`; then parse
   the node identity from the subject (Organization exactly `["subspace node"]`,
   `serialNumber` = node id, OU `owner=<user id>`, OU `tranche=<tranche id>`; all three
   non-empty) (`server/ca/ca.go:534-548`, `core/api/api.go:405-421`). On failure → **401**
   `{"error":"node certificate not valid"}`.
3. Look the node up by the subject's node id. If it does not exist, **or** the stored
   `node_cert_serial` is not equal to the leaf serial rendered as lowercase hex without
   leading zeros (Go `big.Int.Text(16)`) → **401**
   `{"error":"node certificate revoked or node deleted"}`. Only the most recently issued
   node certificate of a node is ever accepted; enrollment and every renewal retire all
   earlier ones. (The coordinator does not consult the revocation list of §7.4 here: the serial
   comparison already refuses everything but the current certificate.)
4. Otherwise the caller is authenticated. Compute **strict** := the stored node's
   `owner_user_id` equals the certificate's `owner=` **and** its `tranche_id` equals the
   certificate's `tranche=`. Strict is false after an admin transfers the node to another
   owner or demotes it to another tranche (the stored serial still matches).

`nodeAuth` does **not** look at node status, owner status or key expiry. Those are
checked per endpoint (§4). The per-node rate limits of §3.1 run right after `nodeAuth`, before
any of the endpoint's own checks and before the request body is read; since v0.5.7 every node
endpoint has one (`server/coord/nodeapi.go:37-48,161-168`).

Node status effects ("active" means `policy.Snapshot.Active`: node status `active`, owner
exists with status `active`, and coordinator time strictly before `key_expires_at`;
`core/policy/policy.go:140-146`):

| Caller state | sync | renew | service-cert | ssh-cert / ssh-host-cert / gate | release, release files |
|---|---|---|---|---|---|
| active, strict | 200 full map / 204 | 200 when due, else **429** (§7) | 200 | per 09/11 | per 10 |
| not active (quarantined, disabled, owner suspended, key expired), strict | 200 **quarantined map** / 204 | 429 when not due, else 403 | 403 | 403 | allowed (per 10) |
| not strict (transferred/demoted) | **409** | 200 if active, else 403 (never "not due") | 409 | 409 | allowed |
| relay-tranche node | **403** | as the rows above | 403 | per 09/11 | allowed |
| deleted, or superseded serial | 401 | 401 | 401 | 401 | 401 |

Every column can additionally answer **429** when the node's bucket for that call (§3.1) is
empty, whatever the node's state (except 401 cases, which `nodeAuth` answers first). Up to
v0.5.6 that held only for renew, the certificate calls and relay sync; since v0.5.7 it also
holds for sync, gate and the two release calls. A sync that is waiting can also end in 429
because the same node started a newer one (§5.8).

---

## 3. Common request/response handling

- **Methods and routing.** Routes are registered with Go 1.22+ `http.ServeMux` method
  patterns (`server/coord/nodeapi.go:33-49`). A request to a known path with the wrong
  method gets **405** with an `Allow` header and the plain-text body
  `Method Not Allowed`; an unknown path gets **404** with plain-text
  `404 page not found`. These bodies are not JSON.
- **Request bodies.** The coordinator reads at most `MaxRequestBody` = 1 048 576 bytes
  (1 MiB) of the body (`core/api/api.go:45`, `server/coord/nodeapi.go:61-67`). A longer body
  is **silently truncated**, which then fails JSON parsing → 400. An empty body also fails
  parsing → 400 on endpoints that read a body. `Content-Type` is not checked; clients
  SHOULD send `Content-Type: application/json` (the v0.5.7 client does,
  `client/control/control.go:101`).
- **Success bodies** are a single JSON value followed by a newline (Go
  `json.Encoder.Encode`), `Content-Type: application/json`
  (`server/coord/nodeapi.go:51-55`).
- **Error bodies** (every non-2xx produced by the node API itself) are
  `Content-Type: application/json` with

  | JSON | Type | Required | Meaning |
  |---|---|---|---|
  | `error` | string | yes | human-readable message; not a stable machine code |

  (`core/api/api.go:379-382`, `server/coord/nodeapi.go:57-59`). Clients MUST branch on the
  HTTP status, not on the message text.
- **Headers on every response** (added by the web layer, `server/web/web.go:169-181`):
  `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store`, `Cross-Origin-Opener-Policy: same-origin`,
  `Permissions-Policy`, and `Strict-Transport-Security: max-age=63072000` when the origin
  is HTTPS — except the 421 of `-node-api-mesh-only` (§2.1), which is written outside the web
  layer. Informative for clients.
- **Server timeouts:** `ReadHeaderTimeout` 10 s, `IdleTimeout` 2 min; no read/write
  timeout (long-polls hold the response open) (`server/cmd/hyperspace/main.go:327`).
- **Rate limiting:** see §3.1. Since v0.5.7 every endpoint behind `nodeAuth` is rate limited
  per node and answers 429 past its budget, `sync`, `gate`, `release` and release files
  included (up to v0.5.6 those four were not limited, and `sync` was never refused). Within
  `sync`, the maps a node is sent are still paced and, since v0.5.6, the changes it reports
  can be held back; neither refuses anything (§3.1). `relay/sync` is rate limited since
  v0.5.6. Clients MUST follow the backoff in §6.
- **Response size limits on the client:** the v0.5.7 client reads at most 4 MiB
  (4 194 304 bytes) of any JSON response (`client/control/control.go:107`) and 1 MiB for
  `ssh-cert` (`client/control/control.go:211`). A coordinator MUST keep a signed map
  response under 4 MiB; a larger one is truncated and fails to parse on the client, which
  then backs off and retries forever (§6).

### 3.1 Per-node rate limits (new in v0.3.x)

Every call behind `nodeAuth` is rate limited **per node id** (the certificate's
`serialNumber`), with an in-memory token bucket per (class, node)
(`server/coord/limits.go:19-67,145-171`, `server/coord/nodeapi.go:37-48,161-168`,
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
| `POST /api/v1/node/gate`, every request (**new in v0.5.7**; refused with 429; 11 §2) | gate config | 20 | 5 s |
| `POST /api/v1/node/release`, every request (**new in v0.5.7**; refused with 429; 10 §4.1) | release | 10 | 1 min |
| `GET /api/v1/node/release/{version}/{platform}/{name}`, every request, `HEAD` and `Range` requests included (**new in v0.5.7**; refused with 429; 10 §4.2) | release file | 6 | 30 min |
| `POST /api/v1/node/sync`, only when it is about to build a map for the node (**new in v0.5.2**; paced, never refused, §5.4) | sync map | 30 | 3 s |
| `POST /api/v1/node/sync`, only when an active node's report changes its stored state (**new in v0.5.6**; held back, never refused, §5.3 step 5) | sync change | 20 | 30 s |
| `POST /api/v1/relay/sync` (**new in v0.5.6**; 08 §4.2) | relay sync | 30 | 2 s |

- A refused call gets **429** with header `Retry-After: <n>`, `n` = the seconds until the
  next token rounded up to a whole number (at least 1), and the body
  `{"error":"too many requests; try again in <n>s"}` with the same `n`
  (`server/coord/limits.go:161-171`); the endpoint's own checks (including 409 for a
  non-strict caller) are not reached and the request body is not read.
- The limit is taken in one place for every class: after `nodeAuth` has accepted the
  certificate and before the endpoint's handler runs (`limited`,
  `server/coord/nodeapi.go:161-168`). A request that `nodeAuth` refuses (401), one the mux
  refuses (404, 405) and one refused with 421 (§2.1) takes no token.
- The token is taken even if the call then fails for another reason (403, 409, 400, 404, 500,
  503, a 429 "not due" renewal, a 428 touch request, the 429 of a replaced sync, §5.8) or the
  client goes away.
- At most 20 000 keys per class are tracked; the least recently used is forgotten (which only
  loosens its limit). All buckets are lost on a coordinator restart.
- The `sync` class (`limitSync`, `server/coord/limits.go:33,57-61`; **new in v0.5.7**) is an
  ordinary refusing class: every sync request of the node takes a token, whatever becomes of
  the request (a map, 204, 409, 400, 403, 500, the 429 of §5.8, a request the client cancels).
  The budget is sized so that a node that behaves never meets it: such a node makes one sync
  per map it is sent, which the `sync map` class below bounds at 30 and then one per 3 s, and
  one per long-poll that ends without a map (55 s), against 100 and then one per 2 s here.
  Being refused is new for clients: up to v0.5.6 a coordinator never answered a sync with 429.
- The `gate config` class (`limitGateConfig`, `server/coord/limits.go:34,62`; **new in
  v0.5.7**) and the `release` and `release file` classes (`limitRelease`, `limitReleaseFile`,
  `server/coord/limits.go:35-36,63-64`; **new in v0.5.7**) are ordinary refusing classes too.
  They count every request of the calling node, whatever its tranche or state: a gate call by
  a node outside the gate tranches (403) takes a token, and so does every request for a
  release file, also one that ends in 404, a `HEAD`, each `Range` request of a download made
  in parts, and a conditional request answered 304.
- The `sync map` class (`limitSyncMap`, `server/coord/limits.go:30,51,150-159`) uses the same
  buckets but is never answered with 429: a sync that finds its node's bucket empty is held
  back once, for at most 3 s, and then answered (§5.4). Of the first four bullets only the
  last applies to it: its buckets too are bounded and lost on a restart. Since v0.5.7 the
  token is taken for every map the coordinator builds for the node on sync, also one it then
  does not send because it changes nothing for the node (§5.9).
- The `sync change` class (`limitSyncChange`, `server/coord/limits.go:31,52-55`; **new in
  v0.5.6**) is not answered with 429 either, and the same exception applies. It counts the
  changes one node makes to its own live state, each of which raises the map version for
  every node (and up to v0.5.6 sent every node a new map; since v0.5.7 only the nodes whose
  map it changes, §5.9): 20 at once, then one every 30 s. A sync whose report would change the node's stored state
  takes a token; when there is none the report is not stored, the request goes on to its
  long-poll as if it had reported nothing new, and the change waits for a later sync of that
  node (§5.3 step 5). A node's first report since the coordinator started, and every report
  of a node that is not active, takes no token.
- The `relay sync` class (`limitRelaySync`, `server/coord/limits.go:32,56`; **new in
  v0.5.6**) is an ordinary refusing class: the first four bullets apply to it. Its key is the
  calling node's id, whatever the node's tranche, and it runs before every check of the
  endpoint, so the 429 comes before the 409, 503, 400 and 403 of 08 §4.2, also for a caller
  that is not a relay.

A replacement coordinator SHOULD limit these calls similarly; the numbers above are what v0.5.7
clients are known to stay within in normal operation (renewal ≈ once every 3.5–4 days, host
certificates on daemon start and sshd changes, service certificates on `subspace cert issue`;
one sync per long-poll or per map received, §6.1; one gate call per zeropoint refresh, every
30 s by default, 11 §3; one release call for `subspace update --check`, two and one release
file for an update, 10 §6),
and a v0.5.7 relay syncs once per long-poll (55 s), or 1 s after an answer that changed its
configuration (08 §4.6). A coordinator that limits `sync` MUST leave room for that pattern: a
client that sends one sync at a time and starts the next as soon as the last was answered
with a map or 204 MUST NOT be refused. Clients MUST treat 429 as transient and SHOULD honour
`Retry-After`.

**Interop note:** neither the v0.2.x nor the v0.5.7 client reads `Retry-After`. Renewals are
retried by the 30 s maintenance tick (§7.1), so a client whose renewals keep failing (e.g. 403
because it is not active) makes 3 calls and then one per hour gets through; the other attempts
get 429 and are logged as `certificate renewal: … (HTTP 429)`. The relay does not read
`Retry-After` either: a 429 on relay sync is an error like any other to it (back-off 5 s
doubling to 60 s, serving on its cached configuration meanwhile; 08 §4.6). The same goes for
the 429s that are new in v0.5.7: the client's sync loop treats one as any other error (1 s
doubling to 60 s, §6.1), in v0.5.7 and in earlier clients back to v0.2.0; a refused gate call is passed
to zeropoint as a failed fetch, which keeps the configuration it has until its lease ends
(11 §3); a refused release call fails that `subspace update` (10 §4).

---

## 4. Endpoint index

| Method | Path | Auth | Request | Success | Other statuses | Spec |
|---|---|---|---|---|---|---|
| POST | `/api/v1/enroll/start` | none | `EnrollStart` | 200 `EnrollStartResponse` | 400, 429 | 02 |
| POST | `/api/v1/enroll/poll` | none | `EnrollPoll` | 200 `EnrollResult` | 202 pending, 403 denied, 410 expired/unknown, 400, 500 | 02 |
| GET | `/api/v1/root.pem` | none | — | 200 PEM (`application/x-pem-file`) | — | 01/02 |
| POST | `/api/v1/node/sync` | node, strict | `SyncRequest` | 200 `SignedNetMap`; 204 | 400, 401, 403, 409, 421, **429** (rate limit, or replaced by a newer sync; new in v0.5.7), 500 | **§5** |
| POST | `/api/v1/node/renew` | node (strict not required) | `{}` (ignored) | 200 `CertResponse` | 401, 403, 421, **429** (rate limit or not due) | **§7** |
| POST | `/api/v1/node/service-cert` | node, strict | `ServiceCertRequest` | 200 `CertResponse` | 400, 401, 403, 409, 421, 429 | **§8** |
| POST | `/api/v1/node/ssh-cert` | node, strict | `SSHCertRequest` | 200 `SSHCertResponse` | **428** touch needed, 400, 401, 403, 409, 421, 429, 500 | 09 |
| POST | `/api/v1/node/ssh-host-cert` | node, strict | `SSHHostRequest` | 200 `SSHHostResponse` | 400, 401, 403, 409, 421, 429, 500 | 09 |
| POST | `/api/v1/node/gate` | node, strict, gate tranche | `{}` (ignored) | 200 `GateConfig` | 401, 403, 409, 421, 429 (new in v0.5.7), 503 | 11 |
| POST | `/api/v1/node/release` | node | `{}` (ignored) | 200 `ReleaseResponse` | 401, 404 none published, 421, 429 (new in v0.5.7), 500 | 10 |
| GET | `/api/v1/node/release/{version}/{platform}/{name}` | node | — | 200 binary (`application/octet-stream`; Go `http.ServeContent`, so also 206 for `Range`, 304 for `If-Modified-Since`/`If-None-Match`, 416, and `HEAD`) | 401, 404, 421, 429 (new in v0.5.7) | 10 |
| POST | `/api/v1/relay/sync` | node, strict, relay tranche | `RelaySyncRequest` | 200 `RelaySyncResponse`; 204 | 400, 401, 403, 409, 421, 429, 503 | 08 |

421 appears only with `hyperspace serve -node-api-mesh-only` and a request not under the mesh
SNI (§2.1); 429 comes from the rate limits of §3.1, which since v0.5.7 cover every endpoint
with "node" in the Auth column (up to v0.5.6 not sync, gate, release and release files), from
`enroll/start`, from a renewal that is not due (§7) and from a sync that a newer one replaced
(§5.8).

Sources: `server/coord/nodeapi.go:33-49`, `core/api/api.go:32-48,274,464`; handlers in
`server/coord/{nodeapi,ssh,gate,release,relay}.go`. Status details for referenced
endpoints, for the index only:

- `ssh-cert` (`server/coord/ssh.go:85-235`): 409 not strict; 400 malformed JSON or bad
  `public_key`; 403 target unknown or without a grant to or from the caller (one answer for
  both since v0.5.6, 09 §4.1), policy denies, or principal not granted;
  **428** with an `SSHCertResponse` carrying `approve_url` and `approval` when a key touch
  is required and not yet approved (this 428 body is *not* an error object; at most 16
  pending touch approvals per calling node, the oldest dropped first, 09); **409**
  `calling node has no mesh address` (new; only for a caller without a mesh address, after
  policy has allowed it); 500 CA
  missing or signing failure.
- `ssh-host-cert` (`server/coord/ssh.go:252-305`): 409; 400 malformed or bad host key;
  403 node not active; 500 CA missing/signing. The response gains `fqdn` (09).
- `gate` (`server/coord/gate.go:48-101`): 429 from the per-node rate limit, before anything
  else (new in v0.5.7, §3.1); 409; 503 `route assertion key not ready`;
  403 unless the caller is an **active** node in a **gate** tranche. Its `version` field
  uses the same counter as map versions (§5.5) and its lease is 10 min
  (`server/coord/gate.go:22`). The response gains `revoked_serials` (11).
- `release` / release files (`server/coord/release.go:237-272`): 429 from the per-node rate
  limits, before anything else (new in v0.5.7, §3.1); no strict or status
  check beyond `nodeAuth`; 404 when nothing is published or the file is not found; 500 on
  `release` when the published release does not verify.
- `relay/sync` (`server/coord/relay.go:219-279`): 429 from the per-node rate limit, before
  anything else (new in v0.5.6, §3.1); 409; 503 `relay ticket key not ready`;
  400 (malformed, or since v0.5.6 a `day` that is not a date); 403 unless an active relay;
  long-poll identical in shape to §5.4 but answers when
  `version != known_version` (not `>`). The response gains `revoked_serials` (08).

---

## 5. `POST /api/v1/node/sync`

The node's long-poll for its network map. It doubles as the node's state report
(endpoints, ports, observed peer addresses, versions).

### 5.1 Request: `SyncRequest` (`core/api/api.go:104-132`)

| JSON | Type | Encoding | Presence | Meaning |
|---|---|---|---|---|
| `known_version` | uint64 | number | always | `version` of the map the node currently applies; `0` = none |
| `endpoints` | []AddrPort | strings | omitempty | the node's own local candidate addresses, **in preference order** |
| `wg_port` | uint16 | number | always | the node's WireGuard UDP listen port |
| `pq_port` | uint16 | number | always | the node's PQ-exchange UDP port (v0.5.7 client: `wg_port + 1`) |
| `ssh_port` | uint16 | number | omitempty | port of the daemon's managed sshd on the mesh address; 0/absent = not running |
| `observed` | []ObservedEndpoint | objects | omitempty | where this node currently sees its peers (§5.2) |
| `mapped` | []AddrPort | strings | omitempty | this node's public mapping(s) as relays echo them (userspace datapath only) |
| `nat` | string | — | omitempty | `""`, `"none"`, `"endpoint-independent"`, `"symmetric"`, `"unknown"` |
| `client_version` | string | — | always | the client release, e.g. `"v0.5.7"` |
| `ssh_host_legacy` | bool | — | omitempty | **new in v0.3.x.** `true` when the system sshd was configured by a pre-v0.3.0 `subspace ssh setup-host` (it accepts only plain-login SSH principals). **Changed in v0.5.7:** the coordinator still accepts and stores the field, but nothing reads it: SSH user certificates carry `<login>@<target fqdn>` only (09). Up to v0.5.6 the coordinator added the plain login to SSH certificates for a node that reported `true` while it ran no managed sshd |
| `datapath` | string | — | always | `"kernel"` or `"userspace"` |
| `os` | string | — | always | Go `GOOS`, e.g. `"linux"`, `"darwin"` |
| `arch` | string | — | always | Go `GOARCH`, e.g. `"amd64"`, `"arm64"` |

`ObservedEndpoint` (`core/api/api.go:584-588`):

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
  "client_version": "v0.5.7",
  "datapath": "kernel",
  "os": "linux",
  "arch": "arm64"
}
```

### 5.2 What a client sends (v0.5.7 behaviour; normative where marked)

Recomputed on every iteration of the sync loop (`client/daemon/daemon.go:386-390`):

- `endpoints`: every address on every interface that is up and not loopback, excluding
  link-local, `100.64.0.0/10` (CGNAT/Tailscale) and IPv4 `/32` (point-to-point tunnel)
  addresses, each paired with `wg_port`; the address the OS uses as the source for the
  default route (UDP "connect" to `192.0.2.1:9`) is moved to the front; then the list is
  cut to **8** entries (`client/daemon/daemon.go:774-815,1505-1514`). Order is the node's
  preference and the coordinator preserves it (§5.3).
- `observed`: for each WireGuard peer whose current endpoint is valid, not a relay
  virtual address, not loopback, and whose last handshake is at most **15 minutes** ago
  (`observedFor`; **changed in v0.5.7**: up to v0.5.6 it was 150 s, and by upstream's account
  an idle session's handshake is older than that every other minute, so its observation
  came and went, each time a counted change, §5.3 step 5), one
  entry `{peer: <node id from the current map>, addr: <that endpoint>}`
  (`client/daemon/daemon.go:1474-1503`). **Since v0.5.2** the list is sorted by `peer`
  (byte order), then by `addr` (IPv4 before IPv6, then by address, then by port), so an
  unchanged set of observations is the same report on every sync
  (`client/daemon/daemon.go:1496-1501`).
- `mapped` and `nat`: only on the userspace datapath (from relay echoes, see 07)
  (`client/daemon/daemon.go:388-390`). A v0.5.7 Linux node behind NAT uses the userspace
  datapath by default (02 §3.2), so it reports them too.
- `ssh_port`: the managed sshd's current port, 0 if not running.
- `ssh_host_legacy`: whether `/etc/ssh/sshd_config.d/50-subspace.conf` exists without an
  `AuthorizedPrincipalsCommand ` line (`client/sshd/sshd.go:584-598`). The v0.5.7 client still
  sends it; a v0.5.7 coordinator does nothing with it (§5.1).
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

### 5.3 Coordinator processing (`server/coord/nodeapi.go:170-237`)

**New in v0.5.7:** before anything below, right after `nodeAuth`, the request takes a token
from the calling node's `sync` bucket (§3.1: 100, then one per 2 s). Without one it is
answered **429** `{"error":"too many requests; try again in <n>s"}` with `Retry-After`, and
none of the steps below runs: the body is not read and the report is not recorded
(`server/coord/nodeapi.go:40,161-168`).

Then, in this order:

1. If not strict → **409** `{"error":"node identity changed; renew the node certificate"}`
   (body not read).
2. Parse the body (§3) → **400** `{"error":"malformed request"}` on failure.
3. If the caller's node is in the relay tranche → **403**
   `{"error":"relays are not mesh peers; use /api/v1/relay/sync"}`.
4. Build the node's live state and store it **in memory only** (not in the persistent
   store, not audited) (`server/coord/coord.go:69-85`):
   - `wg_port`, `pq_port`, `ssh_port`, `ssh_host_legacy` copied; `last_seen` = now.
   - `client_version`: kept if empty or, after ASCII lower-casing, 1–64 bytes of `a-z`, `0-9`,
     `.`, `-`, `+`, `_`; anything else becomes `""` (`cleanVersion`,
     `server/coord/enroll.go:108-115`). (v0.2.x stored any string.)
   - `datapath`: kept only if `kernel` or `userspace`; anything else becomes `""`
     (`server/coord/nodeapi.go:334-341`). (v0.2.x stored any string.)
   - `nat`: kept only if one of `none`, `endpoint-independent`, `symmetric`, `unknown`;
     anything else becomes `""` (`server/coord/nodeapi.go:343-350`).
   - `endpoints`: each entry is unmapped (`::ffff:a.b.c.d` → `a.b.c.d`) and kept if *usable*
     (below), not already present, and fewer than **16** kept so far; order preserved
     (`server/coord/nodeapi.go:201-206`, `server/coord/netmap.go:24`). (v0.2.x kept any valid
     address, including port 0, loopback and link-local, and did not unmap.)
   - `observed`: for each entry, the address is unmapped (`::ffff:a.b.c.d` → `a.b.c.d`);
     it is dropped if `peer` is empty, equals the caller's own id, the address is not
     *usable* (below), it duplicates an earlier kept entry, or **64** are already kept.
     Unknown peer ids are kept here and filtered later (04 §6.2). **New in v0.5.2:** the kept
     entries are then sorted by `peer` (byte order), then by address (IPv4 before IPv6, then
     by address, then by port) (`server/coord/nodeapi.go:214-219`); the 64 kept are still
     the first 64 acceptable entries in the order the node sent them.
   - `mapped`: each entry kept if usable, not a duplicate, and fewer than **8** kept
     (not unmapped).
   - *Usable* (`usableAddr`, `server/coord/nodeapi.go:324-332`): valid, port ≠ 0, and the IP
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
     A v0.5.7 client discards such candidates itself (04 §12.5), so it is safe with an older
     coordinator; clients up to v0.5.6 rely on the coordinator. A coordinator MUST NOT pass a
     reported address that has a zone on to peers, and SHOULD drop reported addresses inside
     the mesh ranges. (`public`, below, is not a reported address and is not put through
     this test.)
   - `public`: the IP part of the TCP peer address of this request (`RemoteAddr`),
     unmapped. This is the node's NAT's public address when behind NAT. It is exposed to
     the node as `self.public_addr` and to peers as a candidate (04 §6.3). A coordinator
     behind a TCP/TLS-terminating proxy would see the proxy instead; v0.5.7 terminates TLS
     itself.
5. Record the node's live state (`updateState`, `server/coord/coord.go:379-406`). The report
   counts as a **change** when there was no stored state, or when any of
   `client_version`, `endpoints`, `public`, `wg_port`, `pq_port`, `ssh_port`, `observed` or the
   node's *mapped candidates* differs from the stored state. The mapped candidates are `mapped` when
   `nat` is `endpoint-independent` and empty otherwise (`server/coord/coord.go:91-96`): behind an
   endpoint-independent NAT they become candidates in peers' maps (04 §6.3), so a change must
   reach the peers. `last_seen`, `datapath`, `ssh_host_legacy`, and `mapped`/`nat` while not
   endpoint-independent do not count. The comparison is order-sensitive for `endpoints` and
   `mapped`. `observed` is compared as stored, i.e. sorted, so since v0.5.2 a report that
   lists the same observations in another order is not a change (up to v0.5.1 it was, see
   §5.2). (v0.2.x ignored `mapped` and `nat` entirely.)

   What is then done depends on the node (**changed in v0.5.6;** up to v0.5.5 every report
   was stored and every change incremented the **live-state counter** and woke every waiting
   long-poll):
   - *Active node, change.* "Active" is §2.3's, evaluated once when the request arrives
     (`server/coord/nodeapi.go:184-190,228`). The change takes a token from the node's
     `sync change` bucket (§3.1: 20, then one per 30 s), except the first report since the
     coordinator started, which needs none. With a token, or none needed, the report replaces
     the stored state, the live-state counter is incremented and every waiting long-poll wakes
     (§5.4). Without one the change is **held**: the stored state stays as it was, only its
     `last_seen` is set to now, the counter is not incremented and nobody wakes. The request
     is neither refused nor told: it goes on to step 6 like a report that changed nothing.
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
6. **New in v0.5.7:** make this request the node's one sync, ending the node's earlier sync
   if one is still waiting (§5.8). Then long-poll (§5.4). A request that ended in step 1, 2
   or 3, or with the 429 above, never gets here and ends no earlier sync.

### 5.4 Long-poll semantics

```
deadline := now + LongPoll            (LongPoll = 55 s, api.DefaultLongPoll)
paced := false
known := known_version                (the version this node is up to date with)
loop:
    ver := version()                  (§5.5)
    holds := the coordinator has a record of the map it last sent this node,
             and that map's version == known_version                  (new in v0.5.7, §5.9)
    refresh := not holds, or now >= that map's lease_expires - 12 h   (new in v0.5.7, §5.9)
    if ver != known or refresh:
        take a token from this node's "sync map" bucket (§3.1)        (new in v0.5.2)
        if there was none and not paced:
            paced := true
            wait until the next token is due (≤ 3 s), then go to loop
                replaced by a newer sync meanwhile → reply 429 (§5.8)
                client gone meanwhile → return without a response
        if replaced by a newer sync → reply 429 (§5.8)                 (new in v0.5.7)
        build the node's map at version ver
        if not refresh and the map's digest == the recorded digest:   (new in v0.5.7, §5.9)
            known := ver              (nothing new for this node: send nothing, go on waiting)
        else:
            sign the map, record (ver, digest, lease_expires) for this node,
            reply 200 SignedNetMap
    wait for: any store commit | any increment of the live-state counter | deadline
              | replaced by a newer sync | client gone
        store commit, counter → go to loop
        deadline    → reply 204 No Content (empty body)
        replaced    → reply 429 (§5.8)                                 (new in v0.5.7)
        client gone → return without a response
```

(`server/coord/nodeapi.go:230-322`, `core/api/api.go:46`)

Up to v0.5.6 the loop had no `known`, `holds`, `refresh` or digest and no 429: it built,
signed and sent a map whenever `ver != known_version`, and otherwise waited.

- **When a map is sent (changed in v0.5.7).** The coordinator MUST send a node a map, without
  waiting for the long-poll deadline, when the map it would build differs from the map the
  node holds in anything but `version`, `issued`, `lease_expires` and `tickets`, and when it
  cannot tell which map the node holds. In particular `known_version = 0` always gets a
  map, and a node holding a version issued before a coordinator restart gets the current
  map. A version under which the node's map says the same as the one it holds need not be
  sent, and v0.5.7 does not send it (§5.9); a coordinator up to v0.5.6 sent a map for every
  version, so there `ver != known_version` alone decided, and a node whose own report
  incremented the live-state counter (§5.3 step 5) always got a map back. Up to v0.5.1 the
  answer was always immediate.
- **Map pacing (new in v0.5.2).** Each map built for a node on sync takes a token from that
  node's `sync map` bucket: 30 maps at once, then one more every 3 s (§3.1). A sync that is
  due a map while the bucket is empty is held back **once**, until the next token is due (at
  most 3 s), and then answered with the map that is current at that time; if there is still
  no token the map is built anyway. Pacing never
  produces a 429 or a 204, and a request is delayed at most once, so a map is sent at most
  about 58 s after the request arrived. The token is taken before the map is built, also
  when building then fails (500) and, since v0.5.7, when the map is then not sent because it
  changes nothing for the node (§5.9). A coordinator MAY pace differently, but it MUST NOT
  withhold, beyond such a bounded delay, a map a node is due under the previous bullet.
- The comparison of versions is **inequality** (since v0.2.1; v0.2.0 used strictly greater,
  see §5.5) (`server/coord/nodeapi.go:254-256`).
- Any wake-up re-evaluates. Versions are mesh-global, so a change anywhere (any store
  commit that changes state, any increment of the live-state counter: a node's counted change
  of state, §5.3 step 5, or since v0.5.6 an expiry, §5.5) wakes every waiting sync. Each then
  has its node's map built again, at the price of one `sync map` token, and since v0.5.7
  sends it only if it differs from the map the node holds in more than `version`, `issued`,
  `lease_expires` and tickets (§5.9). Up to v0.5.6 every waiting node was sent the freshly
  built map, also when its content was unchanged apart from those fields. Commits that only
  append to the audit/SSH-log journal do not wake anyone (§5.5).
- 204 means "no map for this node in this long-poll". It carries no body. Since v0.5.7 it does
  **not** mean that the coordinator's version equals `known_version`: the version may have
  moved any number of times without changing this node's map. A node that gets 204 asks again
  with the same `known_version`; if the version has moved since that map, the coordinator
  builds the node's map once more (one token), finds it unchanged and waits.
- `LongPoll`, plus any pacing delay, MUST be below the client's response-header timeout
  (70 s in v0.5.7, §6.4); v0.5.7 uses 55 s, not configurable, plus at most 3 s.
- **429** (new in v0.5.7): the node's `sync` budget is used up (§3.1, before any of this), or
  a newer sync of the same node took this one's place (§5.8).
- **500** `{"error":"..."}` if building or signing the map fails (e.g. the node was
  deleted between authentication and build: `"node not found"`; or ticket signing fails).

### 5.5 Map versions

- `version()` = *store state sequence* + *live-state counter*
  (`server/coord/coord.go:420-425`). The store state sequence is the sequence number of the
  last commit of the coordinator's write-ahead log that changed a non-journal table
  (`Store.Watch`, `server/store/store.go:375-383`): admin actions, sign-ins (sign counts),
  enrollments, renewals, service certificates, touch-approved SSH certificates, relay usage
  writes, …. Commits that only append to the audit or SSH-issuance journal — `ssh.host-cert`
  and `ssh.cert` without a touch — **do not** raise it (new in v0.3.x; v0.2.x used the plain
  commit sequence, so every SSH certificate woke the whole mesh). After a restart it equals the
  last commit's sequence. The live-state counter is in memory; since v0.2.1 it
  starts at the coordinator's wall clock in **Unix milliseconds** when the process starts
  (`server/coord/coord.go:102-106`), so in practice versions keep growing across restarts (the
  new start value exceeds the old one by the milliseconds elapsed, which outweighs the
  live-state increments the previous process made, unless it made more than one per
  millisecond on average or the clock stepped back).
- **Expiries (new in v0.5.6;** `RunExpiries`, `server/coord/coord.go:267-304`;
  `Snapshot.NextExpiry`, `core/policy/policy.go:148-174`; started by `hyperspace serve`,
  `server/cmd/hyperspace/main.go:325`**).** Three things change what maps contain by the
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
  waiting for another change; raising the version for all nodes, as v0.5.6 and v0.5.7 do, is
  one way.

  *(Informative.)* The instant is the earliest time later than now among the `expires_at` of
  every pinhole, the `review_at` of every route with status `active`, and the
  `key_expires_at` of every node with status `active` (whatever its owner's status). The
  job sleeps until then, recomputes whenever the store changes, and looks again at least
  once an hour; a wake-up that finds the instant not reached by the coordinator's clock
  raises nothing. One increment is made per instant, also when the instant changes no map
  (a pinhole between nodes that are not active, for example). Entries of `revoked_certs` and
  `service_certs` reaching `not_after`, which shortens `revoked_serials` (04 §4), are not
  among these instants, and relay sync does not wait on this counter (08 §4.4).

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
  the v0.5.7 client refuses a map whose **`issued`** time is earlier than the `issued` of the
  map it currently applies (§5.6) (`client/daemon/daemon.go:405-438`).
- **Restart behavior (since v0.2.1):** because the live-state counter starts at the
  clock and the long-poll answers any version difference (from v0.2.1 to v0.5.6; for v0.5.7
  see the end of this item), a node holding a map from before a
  coordinator restart receives the current map on its next sync. **Interop note:** v0.2.0
  coordinators started the counter at 0 and answered only `ver > known_version`, so nodes
  could stall with stale maps after a restart (see the v0.2.0 contract). Versions may still
  go *down* if the coordinator's clock steps backwards across a restart; v0.5.7 coordinators
  answer anyway and clients accept the version. **Since v0.5.7** the restarted coordinator
  also has no record of the maps it sent before, so every node is sent one map on its first
  sync after a coordinator restart, whatever `known_version` it reports (§5.9). A replacement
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
  map does not change. v0.2.x to v0.5.7 clients accept such a map.
- **Interop note (idle lease, coordinators up to v0.5.6):** those coordinators sent a map
  only when the version changed and never re-issued one because its lease was ageing. In a
  mesh where no commit, no counted live-state change and (in v0.5.6) no expiry of the kind
  above happened for 24 h, every client's lease expired; a
  client whose map had peers failed closed (removed all peers) and sent `known_version: 0` on
  its next poll, which restored service within roughly one long-poll period (≤ ~85 s).
  Journal-only commits, which have not changed the version since v0.3.x, made such idle
  periods slightly more likely. A v0.5.7 client behaves the same way toward such a
  coordinator (§6.3).

### 5.6 Response 200: `SignedNetMap` (`core/api/api.go:134-164`)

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
   (`client/daemon/daemon.go:406-409`);
5. reject the map if its `issued` is earlier than the `issued` of the map it currently applies
   (new in v0.3.0; `client/daemon/daemon.go:411-417`, `newerMap` at `client/daemon/daemon.go:531-543`),
   so a correctly signed older map replayed within its lease cannot undo a quarantine or a
   revocation. Equal `issued` is accepted. The closed map a client applies when it fails closed
   (§6.3; zero `issued`) never blocks a later map. **Exception (new in v0.4.0):** if the held map's `issued` is more
   than 5 minutes ahead of the client's clock (it came from a coordinator whose clock ran
   ahead), a map whose `issued` is within 5 minutes of the client's clock is accepted.

`version` plays no part in these checks. Since v0.5.7 a map can arrive that carries the
version of the map the client already holds, with a later `issued` (a lease refresh, §5.9);
a client MUST apply it like any other map that passes steps 1–5.

A rejected map MUST NOT be applied. (v0.5.7 records the error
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
| 200 | `SignedNetMap` | the node is due a map (§5.4): its map changed, the coordinator has no record that the node holds the map it last sent it, or the lease of that map is half over (immediately, or when a change arrives before the deadline; since v0.5.2 up to 3 s later when the node's maps are being paced). Up to v0.5.6: whenever `version != known_version`. Since v0.5.7 the map's `version` can equal `known_version` (§5.9) |
| 204 | none | 55 s passed without the node being due a map. Up to v0.5.6 this meant the version still equalled `known_version`; since v0.5.7 the version may have changed (§5.9) |
| 400 | error | body not valid JSON for `SyncRequest` (including empty or >1 MiB) |
| 401 | error | §2.3 steps 1–3 |
| 403 | error | caller is a relay-tranche node |
| 409 | error | caller not strict (owner or tranche changed) |
| 421 | error | `-node-api-mesh-only` and the request did not use the mesh SNI (§2.1) |
| 429 | error `too many requests; try again in <n>s`, header `Retry-After: <n>` | **new in v0.5.7:** the node's `sync` budget is used up (§3.1); answered before the body is read |
| 429 | error `replaced by a newer sync from this node`, header `Retry-After: 1` | **new in v0.5.7:** the same node started another sync while this one was waiting (§5.8) |
| 500 | error | map build or signing failed |
| (TLS failure) | — | presented certificate fails handshake verification (§2.2) |

A non-active (quarantined, disabled, owner-suspended or key-expired) node is **not**
refused: it gets 200 with a map whose `quarantined` is `true` and which has no peers,
relays or tickets (04 §7.3). Its sync still updates its live state, since v0.5.6 without
raising the map version (§5.3 step 5). Whatever it reports, once it holds the map the
coordinator last sent it, such a node's syncs end in 204 until its own map changes or, since
v0.5.7, the lease of that map is half over (§5.9); in v0.5.6 any change of the version by
something else brought it a new map. It is rate limited like any other node (§3.1).

### 5.8 One sync per node (new in v0.5.7)

Source: `syncSlots`, `server/coord/limits.go:69-93,137-143`;
`server/coord/nodeapi.go:230-237,267-270,276-281,315-317`; test `TestOneSyncPerNode`,
`server/coord/limits_test.go:112-142`.

The coordinator keeps at most one sync waiting per node id.

- A sync that has passed §5.3 steps 1–5 (not refused, body parsed, report recorded) becomes
  the node's sync. If an earlier sync of the same node is still waiting, the earlier one is
  ended with

  ```
  HTTP 429
  Retry-After: 1
  {"error":"replaced by a newer sync from this node"}
  ```

  and gets no map; none is built for it.
- Order: the newer request's report is recorded (§5.3 step 5) before it ends the earlier
  one, and the earlier request's report was recorded when that request arrived. A request
  that is refused before step 6 (the rate-limit 429, 409, 400, 403) ends nothing.
- The earlier request notices at the three places it can wait or start work: while held back
  by the pacing of §5.4, right before it builds a map, and in the wait for a change or the
  deadline. A request that has started to build a map when the newer one arrives finishes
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
one node identity: every request but the newest is answered 429. The v0.5.7 client has one
sync loop per tunnel session and sends its next sync only after the previous one returned
or was cancelled by the client itself (§6.1, §6.5), as every client since v0.2.0 does, so it
does not meet this 429 in normal operation; when it does, it backs off like on any error
(§6.1). **Interop note:** two
processes that use the same node identity (a copied state directory) replace each other's
sync in turn; each sees 429, backs off and syncs again (derived from the two loops, not
observed).

A coordinator MAY allow concurrent syncs of one node, as coordinators up to v0.5.6 did.

### 5.9 Maps that change nothing are not sent; leases are refreshed (new in v0.5.7)

Source: `sentMaps`, `mapDigest`, `server/coord/limits.go:95-135`;
`server/coord/nodeapi.go:242-308`; test `TestSyncSkipsUnchangedMaps`,
`server/coord/limits_test.go:400-449`.

The map version counts every change in the mesh (§5.5), and up to v0.5.6 every waiting node
was sent a newly signed map for each one, whether or not its own map had changed. v0.5.7
sends a node a map only when the map says something new to that node, or when the node's
lease needs renewing.

**The record.** For each node id the coordinator remembers, in memory, three things about
the map it last sent that node in answer to a sync: its `version`, a **digest** of its
content and its `lease_expires`. The record is written when the 200 is sent, whether or not
the node receives or applies the map. It is lost when the coordinator restarts.

**The digest** *(informative; it never leaves the coordinator)* is SHA-256 over the Go
`encoding/json` encoding of the `NetMap` (04 §8) with `version` set to 0, `issued` and
`lease_expires` set to the zero time and `tickets` left out. It covers everything else in
the map: `mesh_domain`, `self` (so also `public_addr` and `key_expires_at`), `peers` with
their candidates, ports and versions, `inbound`, `dns`, `search_domains`, `dns_upstreams`,
`revoked_serials`, `quarantined`, `relays` and `mesh_ranges`. Tickets name the node's peer
set under the map's own times (04 §7.2), so they add nothing the rest does not already say.

**The decision.** With the terms of §5.4, evaluated when the request arrives and again at
every wake-up:

- *holds*: there is a record for the node and its `version` equals the request's
  `known_version`. The coordinator then takes the node to hold the map it last sent.
- *refresh*: not *holds*, or the recorded `lease_expires` is 12 h or less away
  (`NetMapLeaseValid / 2`), i.e. half or more of the lease has run.

| | the version equals the one the node is up to date with | the version differs |
|---|---|---|
| *refresh* | build the map and send it | build the map and send it |
| not *refresh* | wait | build the map; send it if its digest differs from the recorded one; otherwise send nothing, take the node as up to date with this version, and wait |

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
   record: after a coordinator restart every node is sent one map on its first sync; a node
   that reports `known_version: 0` (no map, a lease that ran out, §6.3) is sent one at once;
   so is a node whose `known_version` is not the recorded version, for example because the
   last map sent was lost on the way, failed verification or was refused as older (§5.6),
   and it keeps being sent one on every sync until it reports the version it was sent.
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
  `version`, `issued`, `lease_expires` and `tickets`;
- whenever it cannot establish which map the node holds: at the least when `known_version`
  is 0, when it is not the version of the map the coordinator last sent that node, and
  after the coordinator's own restart;
- before the lease of the map the node holds runs out (§5.5).

**Interop note (mixed versions).** Clients up to v0.5.6 need nothing new for a v0.5.7
coordinator: items 1–5 are all within what their sync loop already handles (204, any
`version`, the `issued` order). A v0.5.7 client with a coordinator up to v0.5.6 is sent a map
for every version and gets no lease refresh, as before.

---

## 6. Client sync loop (normative for interop where marked)

Source: `client/daemon/daemon.go:376-477`.

### 6.1 Loop

```
backoff := 1 s
while running:
    known := current map's version, or 0 if none
    POST /api/v1/node/sync {known_version: known, ...}  (cancellable, see 6.5)
    200 → verify (5.6 steps 1–4) and check order (5.6 step 5);
          on verify failure or older map: record error, sleep backoff,
              backoff := min(2·backoff, 60 s)   (new in v0.4.0; earlier: loop at once)
          otherwise backoff := 1 s; apply (04 §11, §12), persist the SignedNetMap; loop at once
    204 → backoff := 1 s, loop at once
    409 → POST /api/v1/node/renew (§7); on success loop at once; on failure record the
          error, sleep backoff, backoff := min(2·backoff, 60 s)   (new in v0.4.1)
    401 → fail closed: apply the closed map with lease_expires = now (§6.3; up to v0.5.6
          an empty map {lease_expires: now}); record
          "the coordinator rejected this node (revoked or deleted); ..."; STOP the sync loop
    anything else (network error, TLS failure, 400, 403, 421, 429, 500, truncated body) →
          record error, sleep backoff, backoff := min(2·backoff, 60 s)
```

- A client MUST fail closed on 401 (remove all peers and stop using relays). It MUST NOT
  keep polling with the rejected certificate in a tight loop.
- A client MUST back off exponentially on errors; v0.5.7 uses 1 s doubling to a cap of
  60 s, no jitter.
- After 200 or 204 the next poll starts immediately. The client sends one sync at a time
  (§5.8).
- **429 on sync (new from a v0.5.7 coordinator).** The v0.5.7 client's loop did not change
  for it and has no case of its own for 429: the rate-limit 429 (§3.1) and the 429 of a
  replaced sync (§5.8) both fall under "anything else". The client records
  `sync: coordinator: <error text> (HTTP 429)`, sleeps `backoff` (1 s after a run of
  successes) and doubles it up to 60 s; the next 200 or 204 resets it. It does not read
  `Retry-After` and keeps the map it has. Clients back to v0.2.0 have the same branch and do
  the same. A client MUST
  treat 429 on sync as a transient error, keep applying its current map until that map's
  lease ends, and try again after a delay; it SHOULD wait at least `Retry-After` seconds.

**Interop notes (v0.5.7 client quirks, unchanged from v0.2.x unless noted):**

- On 409 followed by a failing renewal (e.g. 403 because the node is also not active, or 429
  from the renewal rate limit, §3.1), v0.5.7 backs off (1 s doubling to 60 s). **Interop
  note:** v0.4.0 and earlier clients re-poll immediately, a tight 409/renew loop until the
  condition changes; a coordinator SHOULD tolerate it. Up to v0.5.6 sync 409s were not rate
  limited. Since v0.5.7 each of those syncs takes a `sync` token before the 409 (§3.1), so
  past 100 requests the loop gets 429 instead, which those clients back off on.
- On a map that fails verification, or a correctly signed map that is *older* than the
  applied one (§5.6 step 5), v0.3.x clients re-polled immediately with the same
  `known_version`, so the coordinator answered at once again: a tight loop (bounded since
  v0.5.2 by the map pacing of §5.4 and since v0.5.7 by the `sync` budget of §3.1). **Clients
  since v0.4.0, v0.5.7 included, apply the error backoff (1 s doubling to 60 s) to both.** A
  v0.5.7 coordinator sends the map again on each of these syncs, because the node does not
  report the version it was last sent (§5.9). The older-map case arises when the
  coordinator's clock went backwards (e.g. restarted with a wrong clock, or a replacement
  coordinator restored on a host whose clock is behind): every node holding a map `issued`
  later than the coordinator's current time refuses each new map until the coordinator's clock
  passes that `issued` or the node's lease expires (≤ 24 h; the closed map of
  §6.3 has a zero `issued`, so the next map is accepted). Coordinators MUST keep `issued`
  monotonic across restarts in practice (a correct clock suffices); v0.2.x clients are
  unaffected. A clock that ran *ahead* and was corrected is recovered from at once by v0.5.7
  clients (§5.6 step 5 exception); v0.3.x clients wait until the future time arrives.
- A 421 from a `-node-api-mesh-only` coordinator (only possible for clients that do not send
  the mesh SNI, i.e. v0.2.x) is retried with the error backoff forever.

### 6.2 Persistence and restart

- After applying a verified map the client persists the `SignedNetMap` (not the decoded
  map) in its state file (`client/daemon/daemon.go:432-436`; layout in 12).
- When the tunnel comes up, the client re-verifies the persisted map against the pinned
  key and applies it immediately, before contacting the coordinator
  (`client/daemon/daemon.go:317-328`). (This path does not re-check `self.node_id`.)
  - **If its lease has not expired**, the map is applied as it is; its version becomes the
    first `known_version` and its `issued` the floor for §5.6 step 5.
  - **If its lease is over (new in v0.5.7)**, the closed map made from it is applied (§6.3,
    04 §10.2): the node has its mesh address, the mesh ranges and the mesh domain from the
    start, and no peers. The first `known_version` is then 0 and any map is accepted. Up to v0.5.6 a
    persisted map whose lease was over was not applied at all: the session started with no
    map, and so without the mesh address a map brings, until the first sync answered.

### 6.3 Lease enforcement (fail closed)

- `lease_expires` = `issued` + `NetMapLeaseValid` (24 h) (`core/api/api.go:47`,
  `server/coord/netmap.go:54`).
- A client MUST NOT configure peers, relays or tickets from a map whose `lease_expires` is
  not in the future at apply time, and MUST remove all peers once the lease of the applied
  map passes (`client/daemon/daemon.go:582,617-621,879-882`).
- **Failing closed (changed in v0.5.7).** A v0.5.7 client that fails closed applies a
  **closed map** made from the map it holds (`closedMap`, `client/daemon/daemon.go:662-674`).
  Its fields and what applying it does to peers, routes, the inbound filter and DNS are
  specified in 04 §10.2. For the sync loop what matters is: it keeps the held map's `self`,
  mesh domain, search domains, DNS upstreams and `mesh_ranges`, has no peers, rules, records,
  relays or tickets, and has `version` 0 and a zero `issued`. It is applied in three
  situations:
  1. *The lease of the applied map has passed.* v0.5.7 checks every **30 s**
     (`client/daemon/daemon.go:873-882`) and acts when the applied map still has peers or
     DNS records (up to v0.5.6: only when it had peers); the closed map keeps the old
     `lease_expires`.
  2. *A sync is answered 401* (§6.1): `lease_expires` is the current time
     (`client/daemon/daemon.go:460-466`).
  3. *The tunnel starts from a persisted map whose lease is over* (§6.2): the old
     `lease_expires`.

  Consequences that are part of the observable contract of this chapter:
  - the next poll sends `known_version: 0`, so any reachable coordinator answers with a
    fresh map immediately (in situation 1 after the currently outstanding poll returns,
    ≤ 55 s; in situation 2 there is no next poll);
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
- **Interop note (how often this happens):** with a v0.5.7 coordinator a node that can
  reach the coordinator does not get to situation 1, because its lease is refreshed at half
  time (§5.5). With a coordinator up to v0.5.6 it happens after 24 h without a version
  change, and the next sync restores the map.

### 6.4 Timeouts (v0.5.7 client)

| Call | Timeout | Source |
|---|---|---|
| any request: total (`http.Client.Timeout`) | 75 s (`DefaultLongPoll` + 20 s) | `client/control/control.go:81` |
| response headers (`ResponseHeaderTimeout`) | 70 s (`DefaultLongPoll` + 15 s) | `client/control/control.go:80` |
| idle keep-alive connection | 90 s | `client/control/control.go:79` |
| `enroll/start` | 15 s | `client/daemon/daemon.go:993` |
| `enroll/poll` | until `expires_at` of the enrollment, every `interval` s (min 1) | `client/daemon/daemon.go:1039-1042` |
| `service-cert`, `ssh-cert`, `ssh-host-cert`, `gate` | 20 s | `client/daemon/daemon.go:1293,1341,1352,1363` |
| `renew`, `sync` | no extra deadline (75 s total) | — |
| `release` + file download | 5 min context, capped by the 75 s client timeout per request | `client/daemon/update.go:44` |

A coordinator MUST answer a sync within 70 s of receiving the request headers (55 s
long-poll plus build time). The relay's coordinator client uses the same timeouts
(`relay/coordclient/coordclient.go:104-108`).

### 6.5 Early re-poll

When the local managed-sshd port changes, the client cancels the outstanding sync request
and immediately sends a new one with the new `ssh_port` (`client/daemon/daemon.go:391-404,841-845`).
The coordinator sees a cancelled request (a closed connection or stream) and must simply
drop it. Since v0.5.7 the new request also ends the old one on the coordinator if that one
is still waiting (§5.8), and both count against the node's `sync` budget (§3.1).

---

## 7. `POST /api/v1/node/renew`

Issues a fresh node identity certificate for the **same identity key** (the public key of
the presented leaf), with the node's *current* owner, tranche and FQDN.

Request: any body; the coordinator does not read it. The v0.5.7 client sends `{}`
(`api.RenewRequest`, `core/api/api.go:377`).

Processing (`server/coord/nodeapi.go:357-407`):

1. `nodeAuth` (strict **not** required: this is how a transferred or demoted node moves
   into its new identity), then the per-node renewal rate limit (§3.1: burst 3, one per hour)
   → **429** `too many requests; try again in <n>s`.
2. **Renewal only when due** (new in v0.3.x): let `fqdn` be the node's current FQDN
   (`""` if the node or its tranche is missing) and `due = leaf.NotAfter − 3.5 days` (half of
   the 7-day `LeafLifetime`). If the caller is strict **and** the presented leaf has exactly one
   DNS SAN equal to `fqdn` **and** `now < due` → **429** with header
   `Retry-After: <whole seconds until due, + 1>` and
   `{"error":"the node certificate is not due for renewal until <due, RFC 3339 UTC>"}`; no
   commit. A non-strict caller (transfer, demotion) or a renamed node (SAN ≠ current FQDN) may
   renew at any time.
3. In one store transaction (audit action `node.renew`, actor
   `{user: owner id, host: "node:<node id>"}`):
   1. load the node and its tranche; if missing → **403** `{"error":"node not found"}`;
   2. if the node is not active (§2.3) → **403** `{"error":"node is not active"}`;
   3. if the caller is **not strict**, or (new in v0.4.1) the presented leaf's SAN is not the
      node's current FQDN (a renamed node), retire what was issued for the old identity or name:
      the node's current certificate (`node_cert_serial`, with `node_cert_not_after`, or the
      presented leaf's NotAfter if that is unknown) and every unexpired service certificate move
      to `revoked_certs` (13 §13.2.8), so they appear in `revoked_serials` until they expire
      (`server/coord/nodeapi.go:382-392`). After a rename, those certificates name an FQDN that
      another node may later take;
   4. drop expired entries from `service_certs` and `revoked_certs`;
   5. issue a node certificate: subject from `(node id, owner id, tranche id)` and the
      current FQDN `<node>.<tranche>.<mesh_domain>`; key = the presented leaf's public key;
      issued by the tranche's current intermediate; validity `now − 5 min` to
      `min(now + 7 days, intermediate NotAfter)` (`server/ca/ca.go:66-67,435-453`; profile in
      01). Any CA error → 403 with its message;
   6. store the new serial as `node_cert_serial` and its NotAfter as `node_cert_not_after`
      (this retires the presented certificate at the coordinator at once: further requests with
      it get 401) and commit. The commit changes state, so it raises the map version and every
      node's long-poll wakes (§5.4).

A plain renewal (strict, same name) does **not** put the superseded certificate into
`revoked_certs`: it stays valid for peers, relays and zeropoint until it expires (only the
coordinator refuses it, by the serial comparison of §2.3). This is deliberate: it has the same key,
identity and name as the new one, so revoking it would protect nothing and would make relays drop
the node's registrations on every renewal.

Response 200 `CertResponse` (`core/api/api.go:370-374`):

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `cert_chain` | [][]byte | array of base64 DER | `[leaf, intermediate]` |
| `not_after` | time | RFC 3339 | the leaf's NotAfter |

All errors in step 3 are 403 (not 404/500).

### 7.1 Client renewal timing (`client/daemon/daemon.go:871-942`)

- A client MUST renew before its leaf expires, and SHOULD NOT ask while more than half of
  the leaf's lifetime remains unless its identity or name changed (§7 step 2). v0.5.7 (like
  v0.2.x) checks every **30 s** and renews when less than **3 days** remain
  (`time.Until(leaf.NotAfter) < 72 h`); with the 7-day lifetime that is about 4 days after
  issue, after the coordinator's 3.5-day "due" point. A failed renewal is retried at the next
  30 s tick (error recorded, no other backoff; see the §3.1 interop note for 429s).
- **New in v0.4.1:** the client also renews at the next 30 s tick when its map's `self.fqdn` is
  non-empty and not among the leaf's DNS SANs (the node was renamed), so the coordinator retires
  the old-name certificates promptly (§7 step 3.3) (`client/daemon/daemon.go:883-889`).
- A client also renews on a 409 from sync (§6.1).
- On success the v0.5.7 client checks that `cert_chain` is non-empty, that `cert_chain[0]`
  parses, and that its public key equals the current leaf's (else
  `renewal returned a certificate for another key`, nothing stored). It then MUST: replace its
  stored chain with `cert_chain`, set its stored FQDN to the leaf's first DNS SAN (it changes on
  demotion or rename), persist state, and use the new chain for all subsequent connections
  (v0.5.7 builds a new pinned HTTP client; connections with the old certificate get 401).
  **Since v0.5.6** it then makes every relay register again over a new connection before the old one
  closes (07 §11.2), so relays dropping registrations made with a just-retired certificate don't
  interrupt relayed traffic (`client/daemon/daemon.go:899-942`).
- The relay daemon's renewal (hourly check, same 3-day threshold, also on a 409 from relay sync)
  is in 08 §4.6 and §9. **Changed in v0.5.7:** after renewing, the relay makes its later
  requests on new connections, opened with the new certificate, and a relay sync answered 401
  is tried once more on a new connection (`Reconnect`,
  `relay/coordclient/coordclient.go:43-55`; 08). **Interop note:** relays up to v0.5.6
  (unchanged from v0.2.x) kept their pooled HTTP/2 connection, which stays tied to the
  certificate it was opened with, and because the coordinator accepts only the newest
  certificate (§2.3 step 3) every relay sync after a renewal got 401 until the connection or
  the relay process was replaced (08 §4.6 interop note).

**Interop note (mixed versions):** v0.2.x clients and relays use the same 3-day threshold, so
the "not due" 429 does not affect them in normal operation. A client that renews earlier (e.g.
on every start) gets 429 until 3.5 days before expiry and must keep using its current
certificate. A renamed node is never told to renew (no 409, 13 §13.6.4); a v0.5.7 client renews
within 30 s because its SAN no longer matches, while v0.4.0 and earlier clients keep the old SAN
until their scheduled renewal, and the old-name certificates are retired only then.

### 7.2 Status summary

| Status | When |
|---|---|
| 200 | renewed |
| 401 | §2.3 |
| 403 | node missing, not active, or issuance failed |
| 421 | `-node-api-mesh-only` and not under the mesh SNI (§2.1) |
| 429 | rate limit (§3.1) or not due (§7 step 2); `Retry-After` set in both cases |

### 7.3 Expiry and recovery (informative)

A node whose leaf expired cannot complete a TLS handshake (§2.2) and therefore cannot
renew; it must be re-enrolled (02). A node whose `key_expires_at` passed (90 days for
exposed tranches, 180 days otherwise, `server/coord/netmap.go:294-299`) is not active: it
receives quarantined maps and 403 on renewal until an admin action re-authorizes it (13).

---

## 8. `POST /api/v1/node/service-cert`

Issues a TLS server certificate for `<name>.<node fqdn>` to the calling node only.

Request `ServiceCertRequest` (`core/api/api.go:364-368`):

| JSON | Type | Encoding | Required | Meaning |
|---|---|---|---|---|
| `name` | string | — | yes | one DNS label: 1–63 chars of `a-z`, `0-9`, inner `-`; not reserved (`core/validate/validate.go:26-41`) |
| `public_key` | bytes | base64 of PKIX (SubjectPublicKeyInfo) DER | yes | the service's public key (the v0.5.7 client generates ECDSA P-256) |

Processing (`server/coord/nodeapi.go:413-465`): 429 from the per-node rate limit (§3.1:
burst 10, one per 5 min); 409 if not strict (`node identity changed; renew first`); 400
`malformed request`; 400 with the label error for a bad `name`; 400 `bad public key` if the DER
does not parse; then, in one store transaction (audit action `node.service-cert`, actor
`{user: owner id, host: "node:<node id>"}`): 403 `node is not active`; 403
`relays get no service certificates`; expired entries are dropped from the node's
`service_certs` and `revoked_certs`; 403 `the node already holds 64 unexpired service
certificates` if 64 (`maxServiceCerts`) remain; 403 with the CA's message on issuance failure.
The certificate is issued by the node's tranche intermediate for DNS name
`<name>.<node>.<tranche>.<mesh_domain>`, EKU `serverAuth` only, validity `now − 5 min` to
`min(now + 7 days, intermediate NotAfter)` (`server/ca/ca.go:490-504`).

**Changed in v0.3.x:** issuance is recorded: `{serial, not_after}` is appended to the node's
`service_certs` (13 §13.2.8) and committed. Consequences: the commit raises the map version (every
long-poll wakes, §5.5); while the node is not active, or after a transfer or demotion, the
serial is listed in `revoked_serials` (maps, gate configs, relay syncs) until it expires, and
v0.5.7 zeropoint refuses an upstream presenting it (11). v0.2.x issued without a commit and the
certificate could not be revoked.

Response 200: `CertResponse` (§7). The v0.5.7 client checks that the chain is non-empty, that
the leaf parses, has a DNS SAN and carries the key it generated (else `coordinator returned a
certificate for another name or key`) (`client/daemon/daemon.go:1278-1315`). No renewal is
performed by the daemon; callers re-run `subspace cert` (12).

---

## 9. Backward compatibility (v0.1.x, v0.2.x)

- The coordinator never requires any `SyncRequest` field: absent ports are 0, absent
  lists empty, absent `ssh_host_legacy` false. A peer that has not synced since the coordinator
  process started has no live state; it still appears in maps but without `endpoints`, with
  `pq_port` 0 and no `client_version` (04 §7.4). A v0.5.7 client sends such a peer
  authenticated PQ Inits, as v0.5.4 to v0.5.6 clients do; v0.2.1 – v0.5.3 clients picked
  the v1 exchange, which v0.5.5 removed, and v0.2.0 clients the current one without
  authentication (06 §7.2, §10.1).
- **Changed in v0.5.5:** a client that reports a release below `v0.2.0` in `client_version`
  is still served by the coordinator like any other, but peers on v0.5.5 or later no longer
  establish a PQ PSK with it: clients of that age speak only the removed v1 exchange
  (06 §10.2).
- A v0.2.x/v0.5.7 client tolerates maps from a coordinator that does not send
  `self.public_addr` (v0.1.0): endpoint choice falls back to "first public candidate"
  (04 §12.4) (`client/daemon/endpoint_test.go`).
- v0.5.7 adds no request field and no required one. Optional fields added since v0.2.x:
  `fingerprint` (enroll start response; since v0.5.7 a client refuses to enroll without it,
  02), `ssh_host_legacy` (sync request; without effect since v0.5.7, §5.1), `fqdn` (SSH host
  response), `revoked_serials` (gate config, relay sync), and in v0.5.7 `mesh_ranges` in the
  network map (04 §3.1). Statuses added since v0.2.x: 429 (rate limits, renewal not due), 421
  (only with `-node-api-mesh-only`), 409 `calling node has no mesh address` on `ssh-cert`,
  and in v0.5.7 429 on `sync`, `gate`, `release` and release files (§3.1) and for a replaced
  sync (§5.8). The v0.1.x sources were not examined (Open question 1).
- **v0.5.7 coordinator, clients up to v0.5.6.** Nothing in a request changes. Such a client
  is sent fewer maps (204 where it used to get an unchanged map), can be sent a map with
  the version it holds, and has its lease refreshed (§5.9); it accepts all of this. It
  ignores `mesh_ranges` (04 §3.1). It can be answered 429 on sync, gate and release calls and treats
  that as an error (§3.1). Its reported addresses with a zone or inside the mesh are
  dropped (§5.3). Its `ssh_host_legacy` no longer earns it plain-login certificates (09).
- **v0.5.7 client, coordinator up to v0.5.6.** The client gets a map for every version and
  no lease refresh, so its lease runs out in a mesh idle for 24 h (§5.5, §6.3); it never
  sees 429 on sync; the maps carry no `mesh_ranges` (04 §3.1). Peers' candidates may include
  zoned or mesh addresses, which the v0.5.7 client discards itself (04 §12.5).
- **Coordinator first.** v0.2.x clients and relays work with a v0.5.7 coordinator (unless
  `-node-api-mesh-only` is on, §2.1). v0.5.7 clients and relays need a v0.3.x coordinator for
  everything after enrollment (mesh TLS, §2.1).
- A v0.5.7 coordinator stores `client_version` and `datapath` only when well-formed (§5.3);
  odd values from third-party clients become `""` (peers then treat the version as unknown, 06).

---

## 10. Open questions

1. The exact request/response differences of the live v0.1.0 coordinator and v0.1.x
   clients are not derivable from the v0.5.7 snapshot.
2. (Resolved in v0.4.0.) `revoked_serials` now also lists a **deleted** node's unexpired
   certificates (node and service), kept in `retiredcerts` until they expire (01 §7,
   13 §13.2.15); v0.3.x coordinators left them out.
3. Which public-key algorithms `service-cert` accepts beyond what `x509.ParsePKIXPublicKey`
   parses and the CA can sign is not pinned down here (see 01).
4. The renewal "due" rule (§7 step 2) uses `ca.LeafLifetime / 2` relative to the presented
   leaf's NotAfter. A leaf that was capped by its intermediate's expiry (shorter than 7 days) is
   therefore "due" earlier than half its actual lifetime; whether that is intended is not stated.

## 11. Docs vs code

- docs/spec.md §3 "Lifecycle" says suspending a user denylists their node and service
  certificates. v0.5.7 does this through `revoked_serials` (node certificate and unexpired
  service certificates of every inactive node, plus certificates retired by transfer or
  demotion): zeropoint refuses such upstream certificates, relays refuse such registrations, and
  v0.5.7 nodes refuse relays presenting them. Node certificates are also rejected by the
  coordinator through the §2.3/§2.2 status checks. Since v0.4.0 deleted nodes are covered too
  (Open question 2).
- docs/spec.md §3 says clients that miss an update fail closed once their lease expires;
  v0.5.7 does so. Up to v0.5.6 leases also expired in an idle mesh; since v0.5.7 the
  coordinator refreshes them at half time, as docs/spec.md §0 now says ("The coordinator
  sends a node its map again when the lease it holds is half over"; §5.5, §5.9).
- docs/spec.md does not mention the per-node limits on sync, gate and release calls or the
  one-sync-per-node rule; they are in the code only (§3.1, §5.8).
- docs/spec.md §5 describes the mesh TLS name and `-node-api-mesh-only` as implemented (§2.1).
  It says the mesh certificate is "renewed automatically"; v0.5.7 re-issues it when a third of
  its 30-day lifetime is left, and on every restart.
