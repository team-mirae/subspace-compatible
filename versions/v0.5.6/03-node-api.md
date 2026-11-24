<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 03 — Node API (`/api/v1/...`)

Release: **v0.5.6** (snapshot commit 8f16cec). Copyright (c) 2026, Mirae Research.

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
  (plain `json.Unmarshal`, no `DisallowUnknownFields`) (`server/coord/nodeapi.go:58-64`,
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
  chains to the mesh root and has DNS SAN `hyperspace.<mesh_domain>` and EKU `serverAuth`. v0.5.6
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
  `relay/coordclient/coordclient.go:58-70`). TLS MinVersion 1.2, `ForceAttemptHTTP2: true`
  (`client/control/control.go:79`).
- **Enrollment** and `root.pem`: as 02 §3.1 (system roots plus optional `--ca`, SNI
  `control_host`; `client/control/control.go:42-58`).
- **Map authenticity does not rest on TLS.** Every network map is signed with the coordinator's
  Ed25519 identity key that the node pinned at enrollment (§5.6). The control host's name may
  change without re-enrollment as long as the old URL still reaches the coordinator; its public
  TLS certificate no longer matters to enrolled v0.3.x nodes.

**Interop note (mixed versions):**

- v0.2.x nodes and relays send SNI `control_host` and verify the public certificate, so a
  v0.5.6 coordinator serves them unchanged — unless `-node-api-mesh-only` is set, in which case
  every sync, renewal, certificate, gate, release and relay call of theirs gets 421 (the
  v0.2.x client treats it as an ordinary error and backs off forever; §6.1).
- A v0.5.6 node or relay **cannot use a v0.2.x coordinator's node API**: that coordinator has no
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
  identity key (`client/daemon/daemon.go:332-348`). The intermediate MUST be sent; the
  server only holds the root. The same client certificate is presented under either SNI
  (§2.1).
- **Interop note:** because verification happens in the TLS handshake, a presented
  certificate that is expired, not yet valid, not chained to the root, or lacks the
  `clientAuth` EKU makes the **handshake fail** (TLS alert, no HTTP response) rather than
  produce a 401. A client whose leaf has expired can therefore not renew; it must
  re-enroll (§7.3).
- Enrollment endpoints and `GET /api/v1/root.pem` are called *without* a client
  certificate (the v0.5.6 client uses a separate, unpinned `control.Client` with no certificate
  for enrollment, `client/daemon/daemon.go:896`).

### 2.3 Node authentication (`nodeAuth`)

Every endpoint marked "node" in §4 runs this check before its handler
(`server/coord/nodeapi.go:125-154`). The coordinator MUST implement it exactly:

1. If the request carries no verified peer certificate → **401** `{"error":"node certificate required"}`.
2. Verify `PeerCertificates[0]` against the root pool with `PeerCertificates[1:]` as
   intermediates, at the coordinator's current time, requiring EKU `clientAuth`; then parse
   the node identity from the subject (Organization exactly `["subspace node"]`,
   `serialNumber` = node id, OU `owner=<user id>`, OU `tranche=<tranche id>`; all three
   non-empty) (`server/ca/ca.go:534-548`, `core/api/api.go:399-415`). On failure → **401**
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
any of the endpoint's own checks.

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

Any column marked with a rate limit in §3.1 can additionally answer **429** when the node's
bucket is empty, whatever its state (except 401 cases, which `nodeAuth` answers first).

---

## 3. Common request/response handling

- **Methods and routing.** Routes are registered with Go 1.22+ `http.ServeMux` method
  patterns (`server/coord/nodeapi.go:32-46`). A request to a known path with the wrong
  method gets **405** with an `Allow` header and the plain-text body
  `Method Not Allowed`; an unknown path gets **404** with plain-text
  `404 page not found`. These bodies are not JSON.
- **Request bodies.** The coordinator reads at most `MaxRequestBody` = 1 048 576 bytes
  (1 MiB) of the body (`core/api/api.go:45`, `server/coord/nodeapi.go:58-64`). A longer body
  is **silently truncated**, which then fails JSON parsing → 400. An empty body also fails
  parsing → 400 on endpoints that read a body. `Content-Type` is not checked; clients
  SHOULD send `Content-Type: application/json` (the v0.5.6 client does,
  `client/control/control.go:101`).
- **Success bodies** are a single JSON value followed by a newline (Go
  `json.Encoder.Encode`), `Content-Type: application/json`
  (`server/coord/nodeapi.go:48-52`).
- **Error bodies** (every non-2xx produced by the node API itself) are
  `Content-Type: application/json` with

  | JSON | Type | Required | Meaning |
  |---|---|---|---|
  | `error` | string | yes | human-readable message; not a stable machine code |

  (`core/api/api.go:373-376`, `server/coord/nodeapi.go:54-56`). Clients MUST branch on the
  HTTP status, not on the message text.
- **Headers on every response** (added by the web layer, `server/web/web.go:169-181`):
  `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store`, `Cross-Origin-Opener-Policy: same-origin`,
  `Permissions-Policy`, and `Strict-Transport-Security: max-age=63072000` when the origin
  is HTTPS — except the 421 of `-node-api-mesh-only` (§2.1), which is written outside the web
  layer. Informative for clients.
- **Server timeouts:** `ReadHeaderTimeout` 10 s, `IdleTimeout` 2 min; no read/write
  timeout (long-polls hold the response open) (`server/cmd/hyperspace/main.go:327`).
- **Rate limiting:** see §3.1. `gate`, `release` and release files are not rate limited.
  `sync` is never refused for its rate: the maps it is sent are paced and, since v0.5.6, the
  changes it reports can be held back (§3.1). `relay/sync` is rate limited since v0.5.6.
  Clients MUST still follow the backoff in §6.
- **Response size limits on the client:** the v0.5.6 client reads at most 4 MiB
  (4 194 304 bytes) of any JSON response (`client/control/control.go:107`) and 1 MiB for
  `ssh-cert` (`client/control/control.go:211`). A coordinator MUST keep a signed map
  response under 4 MiB; a larger one is truncated and fails to parse on the client, which
  then backs off and retries forever (§6).

### 3.1 Per-node rate limits (new in v0.3.x)

Calls that sign something or commit to the store are rate limited **per node id** (the
certificate's `serialNumber`), with an in-memory token bucket per (class, node)
(`server/coord/limits.go:16-80`, `server/coord/nodeapi.go:37-44,158-165`,
`server/ratelimit/ratelimit.go`). A bucket starts full (`burst` tokens), refills continuously at
one token per `every`, and each call takes one token:

| Endpoint | Class | Burst | Refill: one token every |
|---|---|---|---|
| `POST /api/v1/node/renew` | renew | 3 | 1 h |
| `POST /api/v1/node/ssh-host-cert` | host cert | 10 | 10 min |
| `POST /api/v1/node/service-cert` | service cert | 10 | 5 min |
| `POST /api/v1/node/ssh-cert` | SSH cert | 30 | 2 s |
| `POST /api/v1/enroll/start` (per client address, 02 §3.6) | enroll start | 10 | 1 min |
| `POST /api/v1/node/sync`, only when it is about to send a map (**new in v0.5.2**; paced, never refused, §5.4) | sync map | 30 | 3 s |
| `POST /api/v1/node/sync`, only when an active node's report changes its stored state (**new in v0.5.6**; held back, never refused, §5.3 step 5) | sync change | 20 | 30 s |
| `POST /api/v1/relay/sync` (**new in v0.5.6**; 08 §4.2) | relay sync | 30 | 2 s |

- A refused call gets **429** with header `Retry-After: <ceil(seconds until the next token)>`
  and `{"error":"too many requests; try again in <n>s"}`; the endpoint's own checks (including
  409 for a non-strict caller) are not reached.
- The token is taken even if the call then fails for another reason (403, 409, 400, a 429 "not
  due" renewal, a 428 touch request).
- At most 20 000 keys per class are tracked; the least recently used is forgotten (which only
  loosens its limit). All buckets are lost on a coordinator restart.
- The `sync map` class (`limitSyncMap`, `server/coord/limits.go:27,44,59-68`) uses the same
  buckets but is never answered with 429: a sync that finds its node's bucket empty is held
  back once, for at most 3 s, and then answered (§5.4). The three bullets above do not apply
  to it, except that its buckets too are bounded and lost on a restart.
- The `sync change` class (`limitSyncChange`, `server/coord/limits.go:28,45-48`; **new in
  v0.5.6**) is not answered with 429 either, and the same exception applies. It counts the
  changes one node makes to its own live state, each of which sends every node a new map:
  20 at once, then one every 30 s. A sync whose report would change the node's stored state
  takes a token; when there is none the report is not stored, the request goes on to its
  long-poll as if it had reported nothing new, and the change waits for a later sync of that
  node (§5.3 step 5). A node's first report since the coordinator started, and every report
  of a node that is not active, takes no token.
- The `relay sync` class (`limitRelaySync`, `server/coord/limits.go:29,49`; **new in
  v0.5.6**) is an ordinary refusing class: the first three bullets apply to it. Its key is the
  calling node's id, whatever the node's tranche, and it runs before every check of the
  endpoint, so the 429 comes before the 409, 503, 400 and 403 of 08 §4.2, also for a caller
  that is not a relay.

A replacement coordinator SHOULD limit these calls similarly; the numbers above are what v0.5.6
clients are known to stay within in normal operation (renewal ≈ once every 3.5–4 days, host
certificates on daemon start and sshd changes, service certificates on `subspace cert issue`),
and a v0.5.6 relay syncs once per long-poll (55 s), or 1 s after an answer that changed its
configuration (08 §4.6). Clients MUST treat 429 as transient and SHOULD honour `Retry-After`.

**Interop note:** neither the v0.2.x nor the v0.5.6 client reads `Retry-After`. Renewals are
retried by the 30 s maintenance tick (§7.1), so a client whose renewals keep failing (e.g. 403
because it is not active) makes 3 calls and then one per hour gets through; the other attempts
get 429 and are logged as `certificate renewal: … (HTTP 429)`. The relay does not read
`Retry-After` either: a 429 on relay sync is an error like any other to it (back-off 5 s
doubling to 60 s, serving on its cached configuration meanwhile; 08 §4.6).

---

## 4. Endpoint index

| Method | Path | Auth | Request | Success | Other statuses | Spec |
|---|---|---|---|---|---|---|
| POST | `/api/v1/enroll/start` | none | `EnrollStart` | 200 `EnrollStartResponse` | 400, 429 | 02 |
| POST | `/api/v1/enroll/poll` | none | `EnrollPoll` | 200 `EnrollResult` | 202 pending, 403 denied, 410 expired/unknown, 400, 500 | 02 |
| GET | `/api/v1/root.pem` | none | — | 200 PEM (`application/x-pem-file`) | — | 01/02 |
| POST | `/api/v1/node/sync` | node, strict | `SyncRequest` | 200 `SignedNetMap`; 204 | 400, 401, 403, 409, 421, 500 | **§5** |
| POST | `/api/v1/node/renew` | node (strict not required) | `{}` (ignored) | 200 `CertResponse` | 401, 403, 421, **429** (rate limit or not due) | **§7** |
| POST | `/api/v1/node/service-cert` | node, strict | `ServiceCertRequest` | 200 `CertResponse` | 400, 401, 403, 409, 421, 429 | **§8** |
| POST | `/api/v1/node/ssh-cert` | node, strict | `SSHCertRequest` | 200 `SSHCertResponse` | **428** touch needed, 400, 401, 403, 409, 421, 429, 500 | 09 |
| POST | `/api/v1/node/ssh-host-cert` | node, strict | `SSHHostRequest` | 200 `SSHHostResponse` | 400, 401, 403, 409, 421, 429, 500 | 09 |
| POST | `/api/v1/node/gate` | node, strict, gate tranche | `{}` (ignored) | 200 `GateConfig` | 401, 403, 409, 421, 503 | 11 |
| POST | `/api/v1/node/release` | node | `{}` (ignored) | 200 `ReleaseResponse` | 401, 404 none published, 421, 500 | 10 |
| GET | `/api/v1/node/release/{version}/{platform}/{name}` | node | — | 200 binary (`application/octet-stream`; Go `http.ServeContent`, so also 206 for `Range`, 304 for `If-Modified-Since`/`If-None-Match`, 416, and `HEAD`) | 401, 404, 421 | 10 |
| POST | `/api/v1/relay/sync` | node, strict, relay tranche | `RelaySyncRequest` | 200 `RelaySyncResponse`; 204 | 400, 401, 403, 409, 421, 429, 503 | 08 |

421 appears only with `hyperspace serve -node-api-mesh-only` and a request not under the mesh
SNI (§2.1); 429 only on the rate-limited endpoints (§3.1).

Sources: `server/coord/nodeapi.go:32-46`, `core/api/api.go:32-48,263,453`; handlers in
`server/coord/{nodeapi,ssh,gate,release,relay}.go`. Status details for referenced
endpoints, for the index only:

- `ssh-cert` (`server/coord/ssh.go:86-232`): 409 not strict; 400 malformed JSON or bad
  `public_key`; 403 target unknown or without a grant to or from the caller (one answer for
  both since v0.5.6, 09 §4.1), policy denies, or principal not granted;
  **428** with an `SSHCertResponse` carrying `approve_url` and `approval` when a key touch
  is required and not yet approved (this 428 body is *not* an error object; at most 16
  pending touch approvals per calling node, the oldest dropped first, 09); **409**
  `calling node has no mesh address` (new; only for a caller without a mesh address, after
  policy has allowed it); 500 CA
  missing or signing failure.
- `ssh-host-cert` (`server/coord/ssh.go:271-324`): 409; 400 malformed or bad host key;
  403 node not active; 500 CA missing/signing. The response gains `fqdn` (09).
- `gate` (`server/coord/gate.go:48-97`): 409; 503 `route assertion key not ready`;
  403 unless the caller is an **active** node in a **gate** tranche. Its `version` field
  uses the same counter as map versions (§5.5) and its lease is 10 min
  (`server/coord/gate.go:22`). The response gains `revoked_serials` (11).
- `release` / release files (`server/coord/release.go:213-248`): no strict or status
  check beyond `nodeAuth`; 404 when nothing is published or the file is not found.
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
| `pq_port` | uint16 | number | always | the node's PQ-exchange UDP port (v0.5.6 client: `wg_port + 1`) |
| `ssh_port` | uint16 | number | omitempty | port of the daemon's managed sshd on the mesh address; 0/absent = not running |
| `observed` | []ObservedEndpoint | objects | omitempty | where this node currently sees its peers (§5.2) |
| `mapped` | []AddrPort | strings | omitempty | this node's public mapping(s) as relays echo them (userspace datapath only) |
| `nat` | string | — | omitempty | `""`, `"none"`, `"endpoint-independent"`, `"symmetric"`, `"unknown"` |
| `client_version` | string | — | always | the client release, e.g. `"v0.5.6"` |
| `ssh_host_legacy` | bool | — | omitempty | **new in v0.3.x.** `true` when the system sshd was configured by a pre-v0.3.0 `subspace ssh setup-host` (it accepts only plain-login SSH principals); the coordinator then adds the plain login to SSH certificates for this node while it runs no managed sshd (09) |
| `datapath` | string | — | always | `"kernel"` or `"userspace"` |
| `os` | string | — | always | Go `GOOS`, e.g. `"linux"`, `"darwin"` |
| `arch` | string | — | always | Go `GOARCH`, e.g. `"amd64"`, `"arm64"` |

`ObservedEndpoint` (`core/api/api.go:578-582`):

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
  "client_version": "v0.5.6",
  "datapath": "kernel",
  "os": "linux",
  "arch": "arm64"
}
```

### 5.2 What a client sends (v0.5.6 behaviour; normative where marked)

Recomputed on every iteration of the sync loop (`client/daemon/daemon.go:381-385`):

- `endpoints`: every address on every interface that is up and not loopback, excluding
  link-local, `100.64.0.0/10` (CGNAT/Tailscale) and IPv4 `/32` (point-to-point tunnel)
  addresses, each paired with `wg_port`; the address the OS uses as the source for the
  default route (UDP "connect" to `192.0.2.1:9`) is moved to the front; then the list is
  cut to **8** entries (`client/daemon/daemon.go:701-742,1289-1296`). Order is the node's
  preference and the coordinator preserves it (§5.3).
- `observed`: for each WireGuard peer whose current endpoint is valid, not a relay
  virtual address, not loopback, and whose last handshake is at most **150 s** ago, one
  entry `{peer: <node id from the current map>, addr: <that endpoint>}`
  (`client/daemon/daemon.go:1389-1410`). **Since v0.5.2** the list is sorted by `peer`
  (byte order), then by `addr` (IPv4 before IPv6, then by address, then by port), so an
  unchanged set of observations is the same report on every sync
  (`client/daemon/daemon.go:1403-1408`).
- `mapped` and `nat`: only on the userspace datapath (from relay echoes, see 07)
  (`client/daemon/daemon.go:383-385`). A v0.5.6 Linux node behind NAT uses the userspace
  datapath by default (02 §3.2), so it reports them too.
- `ssh_port`: the managed sshd's current port, 0 if not running.
- `ssh_host_legacy`: whether `/etc/ssh/sshd_config.d/50-subspace.conf` exists without an
  `AuthorizedPrincipalsCommand ` line (`client/sshd/sshd.go:547-560`).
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

### 5.3 Coordinator processing (`server/coord/nodeapi.go:167-225`)

In this order:

1. If not strict → **409** `{"error":"node identity changed; renew the node certificate"}`
   (body not read).
2. Parse the body (§3) → **400** `{"error":"malformed request"}` on failure.
3. If the caller's node is in the relay tranche → **403**
   `{"error":"relays are not mesh peers; use /api/v1/relay/sync"}`.
4. Build the node's live state and store it **in memory only** (not in the persistent
   store, not audited) (`server/coord/coord.go:64-80`):
   - `wg_port`, `pq_port`, `ssh_port`, `ssh_host_legacy` copied; `last_seen` = now.
   - `client_version`: kept if empty or, after ASCII lower-casing, 1–64 bytes of `a-z`, `0-9`,
     `.`, `-`, `+`, `_`; anything else becomes `""` (`cleanVersion`,
     `server/coord/enroll.go:108-115`). (v0.2.x stored any string.)
   - `datapath`: kept only if `kernel` or `userspace`; anything else becomes `""`
     (`server/coord/nodeapi.go:284-291`). (v0.2.x stored any string.)
   - `nat`: kept only if one of `none`, `endpoint-independent`, `symmetric`, `unknown`;
     anything else becomes `""` (`server/coord/nodeapi.go:293-300`).
   - `endpoints`: each entry is unmapped (`::ffff:a.b.c.d` → `a.b.c.d`) and kept if *usable*
     (below), not already present, and fewer than **16** kept so far; order preserved
     (`server/coord/nodeapi.go:198-203`, `server/coord/netmap.go:24`). (v0.2.x kept any valid
     address, including port 0, loopback and link-local, and did not unmap.)
   - `observed`: for each entry, the address is unmapped (`::ffff:a.b.c.d` → `a.b.c.d`);
     it is dropped if `peer` is empty, equals the caller's own id, the address is not
     *usable* (below), it duplicates an earlier kept entry, or **64** are already kept.
     Unknown peer ids are kept here and filtered later (04 §6.2). **New in v0.5.2:** the kept
     entries are then sorted by `peer` (byte order), then by address (IPv4 before IPv6, then
     by address, then by port) (`server/coord/nodeapi.go:211-216`); the 64 kept are still
     the first 64 acceptable entries in the order the node sent them.
   - `mapped`: each entry kept if usable, not a duplicate, and fewer than **8** kept
     (not unmapped).
   - *Usable* (`server/coord/nodeapi.go:277-282`): valid, port ≠ 0, and the IP is not
     unspecified, multicast, loopback, or link-local unicast.
   - `public`: the IP part of the TCP peer address of this request (`RemoteAddr`),
     unmapped. This is the node's NAT's public address when behind NAT. It is exposed to
     the node as `self.public_addr` and to peers as a candidate (04 §6.3). A coordinator
     behind a TCP/TLS-terminating proxy would see the proxy instead; v0.5.6 terminates TLS
     itself.
5. Record the node's live state (`updateState`, `server/coord/coord.go:374-401`). The report
   counts as a **change** when there was no stored state, or when any of
   `client_version`, `endpoints`, `public`, `wg_port`, `pq_port`, `ssh_port`, `observed` or the
   node's *mapped candidates* differs from the stored state. The mapped candidates are `mapped` when
   `nat` is `endpoint-independent` and empty otherwise (`server/coord/coord.go:86-91`): behind an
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
     (`server/coord/nodeapi.go:181-187,225`). The change takes a token from the node's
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
6. Long-poll (§5.4).

### 5.4 Long-poll semantics

```
deadline := now + LongPoll            (LongPoll = 55 s, api.DefaultLongPoll)
paced := false
loop:
    ver := version()                  (§5.5)
    if ver != known_version:
        take a token from this node's "sync map" bucket (§3.1)        (new in v0.5.2)
        if there was none and not paced:
            paced := true
            wait until the next token is due (≤ 3 s), then go to loop
                client gone meanwhile → return without a response
        build the node's map at version ver, sign it, reply 200 SignedNetMap
    wait for: any store commit | any increment of the live-state counter | deadline | client gone
        deadline   → reply 204 No Content (empty body)
        client gone → return without a response
```

(`server/coord/nodeapi.go:227-274`, `core/api/api.go:46`)

- The coordinator MUST answer when `ver != known_version` without waiting for the long-poll
  deadline; in particular `known_version = 0` always gets a map, a node whose own report
  incremented the live-state counter (§5.3 step 5: since v0.5.6 an active node's change that
  was not held; before, any change) gets one, because that report raised `ver`, and a node
  holding a version issued before a coordinator restart gets the current map. Up to v0.5.1
  the answer was always immediate.
- **Map pacing (new in v0.5.2).** Each map sent to a node takes a token from that node's
  `sync map` bucket: 30 maps at once, then one more every 3 s (§3.1). A sync that is due a
  map while the bucket is empty is held back **once**, until the next token is due (at most
  3 s), and then answered with the map that is current at that time; if there is still no
  token (several syncs of one node waiting at once) the map is sent anyway. Pacing never
  produces a 429 or a 204, and a request is delayed at most once, so a map is sent at most
  about 58 s after the request arrived. The token is taken before the map is built, also
  when building then fails (500). A coordinator MAY pace differently, but it MUST NOT refuse
  or withhold a map a node is due: clients do not expect 429 on sync and treat any error
  with their backoff (§6).
- The comparison is **inequality** (since v0.2.1; v0.2.0 used strictly greater, see §5.5)
  (`server/coord/nodeapi.go:232-234`).
- Any wake-up re-evaluates. Versions are mesh-global, so a change anywhere (any store
  commit that changes state, any increment of the live-state counter: a node's counted change
  of state, §5.3 step 5, or since v0.5.6 an expiry, §5.5) wakes every waiting node and each
  gets a freshly built map, even if its own content is unchanged apart from `issued`,
  `lease_expires` and tickets. Commits that only append to the audit/SSH-log journal do not
  wake anyone (§5.5).
- 204 means "no different map". It carries no body.
- `LongPoll`, plus any pacing delay, MUST be below the client's response-header timeout
  (70 s in v0.5.6, §6.4); v0.5.6 uses 55 s, not configurable, plus at most 3 s.
- **500** `{"error":"..."}` if building or signing the map fails (e.g. the node was
  deleted between authentication and build: `"node not found"`; or ticket signing fails).

### 5.5 Map versions

- `version()` = *store state sequence* + *live-state counter*
  (`server/coord/coord.go:415-420`). The store state sequence is the sequence number of the
  last commit of the coordinator's write-ahead log that changed a non-journal table
  (`Store.Watch`, `server/store/store.go:375-383`): admin actions, sign-ins (sign counts),
  enrollments, renewals, service certificates, touch-approved SSH certificates, relay usage
  writes, …. Commits that only append to the audit or SSH-issuance journal — `ssh.host-cert`
  and `ssh.cert` without a touch — **do not** raise it (new in v0.3.x; v0.2.x used the plain
  commit sequence, so every SSH certificate woke the whole mesh). After a restart it equals the
  last commit's sequence. The live-state counter is in memory; since v0.2.1 it
  starts at the coordinator's wall clock in **Unix milliseconds** when the process starts
  (`server/coord/coord.go:97-101`), so in practice versions keep growing across restarts (the
  new start value exceeds the old one by the milliseconds elapsed, which outweighs the
  live-state increments the previous process made, unless it made more than one per
  millisecond on average or the clock stepped back).
- **Expiries (new in v0.5.6;** `RunExpiries`, `server/coord/coord.go:262-299`;
  `Snapshot.NextExpiry`, `core/policy/policy.go:148-174`; started by `hyperspace serve`,
  `server/cmd/hyperspace/main.go:325`**).** Three things change what maps contain by the
  clock alone, without a commit: a pinhole reaching `expires_at`, an active route reaching
  `review_at`, and a node's `key_expires_at` passing (04 §2.1, §2.5). At each such instant the
  coordinator increments the live-state counter, which wakes every waiting sync, so every
  node is sent a map built after the instant (subject to the pacing of §5.4), in which the
  pinhole or route grants nothing or the node is no longer active. It logs
  `a pinhole, route review date or node key expired; sending new maps`. Up to v0.5.5 nothing
  raised the version then, and a destination kept the inbound rule of an ended pinhole or
  route until an unrelated change raised the version or its own lease ended (at most 24 h).
  A coordinator MUST send every node whose map such an instant changes a new map without
  waiting for another change; raising the version for all nodes, as v0.5.6 does, is one way.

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
- Within one coordinator process both summands only grow, so versions are strictly
  increasing across the maps a node receives. A map's `version` is the value of `version()`
  at build time.
- The version is global, not per node; two nodes' maps of the same version are built from
  the same store state and live state.
- A client MUST treat `version` as opaque except for echoing it as `known_version`. Clients
  apply verified maps regardless of their version (no monotonicity check on `version`), but
  the v0.5.6 client refuses a map whose **`issued`** time is earlier than the `issued` of the
  map it currently applies (§5.6) (`client/daemon/daemon.go:400-433`).
- **Restart behavior (since v0.2.1):** because the live-state counter starts at the
  clock and the long-poll answers any version difference, a node holding a map from before a
  coordinator restart receives the current map on its next sync. **Interop note:** v0.2.0
  coordinators started the counter at 0 and answered only `ver > known_version`, so nodes
  could stall with stale maps after a restart (see the v0.2.0 contract). Versions may still
  go *down* if the coordinator's clock steps backwards across a restart; v0.5.6 coordinators
  answer anyway and clients accept the version. A replacement coordinator MUST answer whenever
  its current version differs from `known_version` and SHOULD keep versions increasing across
  restarts.
- **Interop note (idle lease):** the coordinator only sends a map when the version
  changes; it never re-issues a map just because the lease is ageing. In a mesh where no
  commit, no counted live-state change and (since v0.5.6) no expiry of the kind above
  happens for 24 h, every client's lease expires; a
  client whose map has peers fails closed (removes all peers) and sends `known_version: 0` on its next poll,
  which restores service within roughly one long-poll period (≤ ~85 s). A coordinator
  SHOULD re-issue a map (answer the poll) when the newest map it sent that node is older
  than half the lease; v0.2.x and v0.5.6 clients accept such a map. (v0.5.6 still does not
  re-issue; journal-only commits, which no longer change the version, make idle periods
  slightly more likely.)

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
   (`client/daemon/daemon.go:401-404`);
5. reject the map if its `issued` is earlier than the `issued` of the map it currently applies
   (new in v0.3.0; `client/daemon/daemon.go:406-412`, `newerMap` at `client/daemon/daemon.go:523-535`),
   so a correctly signed older map replayed within its lease cannot undo a quarantine or a
   revocation. Equal `issued` is accepted. A lease-expiry replacement map (§6.3, zero `issued`)
   never blocks a later map. **Exception (new in v0.4.0):** if the held map's `issued` is more
   than 5 minutes ahead of the client's clock (it came from a coordinator whose clock ran
   ahead), a map whose `issued` is within 5 minutes of the client's clock is accepted.

A rejected map MUST NOT be applied. (v0.5.6 records the error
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
| 200 | `SignedNetMap` | a map with `version != known_version` (immediately, or when a change arrives before the deadline; since v0.5.2 up to 3 s later when the node's maps are being paced, §5.4) |
| 204 | none | 55 s passed with the version still equal to `known_version` |
| 400 | error | body not valid JSON for `SyncRequest` (including empty or >1 MiB) |
| 401 | error | §2.3 steps 1–3 |
| 403 | error | caller is a relay-tranche node |
| 409 | error | caller not strict (owner or tranche changed) |
| 421 | error | `-node-api-mesh-only` and the request did not use the mesh SNI (§2.1) |
| 500 | error | map build or signing failed |
| (TLS failure) | — | presented certificate fails handshake verification (§2.2) |

A non-active (quarantined, disabled, owner-suspended or key-expired) node is **not**
refused: it gets 200 with a map whose `quarantined` is `true` and which has no peers,
relays or tickets (04 §7.3). Its sync still updates its live state, since v0.5.6 without
raising the map version (§5.3 step 5): once it holds the current version, such a node's
syncs end in 204 unless something else changes the version, whatever it reports.

---

## 6. Client sync loop (normative for interop where marked)

Source: `client/daemon/daemon.go:371-469`.

### 6.1 Loop

```
backoff := 1 s
while running:
    known := current map's version, or 0 if none
    POST /api/v1/node/sync {known_version: known, ...}  (cancellable, see 6.5)
    200 → verify (5.6 steps 1–4) and check order (5.6 step 5);
          on verify failure or older map: record error, sleep backoff,
              backoff := min(2·backoff, 60 s)   (new in v0.4.0; earlier: loop at once)
          otherwise backoff := 1 s; apply (04 §12), persist the SignedNetMap; loop at once
    204 → backoff := 1 s, loop at once
    409 → POST /api/v1/node/renew (§7); on success loop at once; on failure record the
          error, sleep backoff, backoff := min(2·backoff, 60 s)   (new in v0.4.1)
    401 → fail closed: apply an empty map {lease_expires: now}; record
          "the coordinator rejected this node (revoked or deleted); ..."; STOP the sync loop
    anything else (network error, TLS failure, 400, 403, 421, 429, 500, truncated body) →
          record error, sleep backoff, backoff := min(2·backoff, 60 s)
```

- A client MUST fail closed on 401 (remove all peers and stop using relays). It MUST NOT
  keep polling with the rejected certificate in a tight loop.
- A client MUST back off exponentially on errors; v0.5.6 uses 1 s doubling to a cap of
  60 s, no jitter.
- After 200 or 204 the next poll starts immediately.

**Interop notes (v0.5.6 client quirks, unchanged from v0.2.x unless noted):**

- On 409 followed by a failing renewal (e.g. 403 because the node is also not active, or 429
  from the renewal rate limit, §3.1), v0.5.6 backs off (1 s doubling to 60 s). **Interop
  note:** v0.4.0 and earlier clients re-poll immediately, a tight 409/renew loop until the
  condition changes (sync 409s are not rate limited); a coordinator SHOULD tolerate it.
- On a map that fails verification, or a correctly signed map that is *older* than the
  applied one (§5.6 step 5), v0.3.x clients re-polled immediately with the same
  `known_version`, so the coordinator answered at once again: a tight loop. **v0.5.6 applies
  the error backoff (1 s doubling to 60 s) to both.** The older-map case arises when the
  coordinator's clock went backwards (e.g. restarted with a wrong clock, or a replacement
  coordinator restored on a host whose clock is behind): every node holding a map `issued`
  later than the coordinator's current time refuses each new map until the coordinator's clock
  passes that `issued` or the node's lease expires (≤ 24 h; the lease-expiry replacement map of
  §6.3 has a zero `issued`, so the next map is accepted). Coordinators MUST keep `issued`
  monotonic across restarts in practice (a correct clock suffices); v0.2.x clients are
  unaffected. A clock that ran *ahead* and was corrected is recovered from at once by v0.5.6
  clients (§5.6 step 5 exception); v0.3.x clients wait until the future time arrives.
- A 421 from a `-node-api-mesh-only` coordinator (only possible for clients that do not send
  the mesh SNI, i.e. v0.2.x) is retried with the error backoff forever.

### 6.2 Persistence and restart

- After applying a verified map the client persists the `SignedNetMap` (not the decoded
  map) in its state file (`client/daemon/daemon.go:427-431`; layout in 12).
- When the tunnel comes up, the client re-verifies the persisted map against the pinned
  key and, **if its lease has not expired**, applies it immediately, before contacting the
  coordinator; its version becomes the first `known_version` and its `issued` the floor for
  §5.6 step 5 (`client/daemon/daemon.go:317-323`). (This path does not re-check `self.node_id`.)

### 6.3 Lease enforcement (fail closed)

- `lease_expires` = `issued` + `NetMapLeaseValid` (24 h) (`core/api/api.go:47`,
  `server/coord/netmap.go:54`).
- A client MUST NOT configure peers, relays or tickets from a map whose `lease_expires` is
  not in the future at apply time, and MUST remove all peers once the lease of the applied
  map passes (`client/daemon/daemon.go:568,515,707-718`).
- v0.5.6 checks every **30 s**; if the applied map's lease has passed and it still has
  peers, it applies a replacement map `{self: <old self>, lease_expires: <old lease>}`
  (version 0, zero `issued`, no peers, no inbound rules, no relays, no tickets). Consequences that are
  part of the observable contract:
  - the next poll sends `known_version: 0`, so any reachable coordinator answers with a
    fresh map immediately (after the currently outstanding poll returns, ≤ 55 s);
  - the inbound filter becomes empty (nothing new admitted);
  - **Interop note:** mesh DNS keeps answering from the last map's records, because the
    replacement map has an empty `mesh_domain` and the DNS stub is only updated from maps
    with a non-empty `mesh_domain` (`client/daemon/daemon.go:621`). The same holds for the
    401 path.

### 6.4 Timeouts (v0.5.6 client)

| Call | Timeout | Source |
|---|---|---|
| any request: total (`http.Client.Timeout`) | 75 s (`DefaultLongPoll` + 20 s) | `client/control/control.go:81` |
| response headers (`ResponseHeaderTimeout`) | 70 s (`DefaultLongPoll` + 15 s) | `client/control/control.go:80` |
| idle keep-alive connection | 90 s | `client/control/control.go:79` |
| `enroll/start` | 15 s | `client/daemon/daemon.go:918` |
| `enroll/poll` | until `expires_at` of the enrollment, every `interval` s (min 1) | `client/daemon/daemon.go:961-965` |
| `service-cert`, `ssh-cert`, `ssh-host-cert`, `gate` | 20 s | `client/daemon/daemon.go:1208,1137,1148,1159` |
| `renew`, `sync` | no extra deadline (75 s total) | — |
| `release` + file download | 5 min context, capped by the 75 s client timeout per request | `client/daemon/update.go:44` |

A coordinator MUST answer a sync within 70 s of receiving the request headers (55 s
long-poll plus build time). The relay's coordinator client uses the same timeouts
(`relay/coordclient/coordclient.go:81-82`).

### 6.5 Early re-poll

When the local managed-sshd port changes, the client cancels the outstanding sync request
and immediately sends a new one with the new `ssh_port` (`client/daemon/daemon.go:386-399,678-682`).
The coordinator sees a closed connection and must simply drop the waiting request.

---

## 7. `POST /api/v1/node/renew`

Issues a fresh node identity certificate for the **same identity key** (the public key of
the presented leaf), with the node's *current* owner, tranche and FQDN.

Request: any body; the coordinator does not read it. The v0.5.6 client sends `{}`
(`api.RenewRequest`, `core/api/api.go:371`).

Processing (`server/coord/nodeapi.go:307-357`):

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
      (`server/coord/nodeapi.go:332-342`). After a rename, those certificates name an FQDN that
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

Response 200 `CertResponse` (`core/api/api.go:364-368`):

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `cert_chain` | [][]byte | array of base64 DER | `[leaf, intermediate]` |
| `not_after` | time | RFC 3339 | the leaf's NotAfter |

All errors in step 3 are 403 (not 404/500).

### 7.1 Client renewal timing (`client/daemon/daemon.go:798-869`)

- A client MUST renew before its leaf expires, and SHOULD NOT ask while more than half of
  the leaf's lifetime remains unless its identity or name changed (§7 step 2). v0.5.6 (like
  v0.2.x) checks every **30 s** and renews when less than **3 days** remain
  (`time.Until(leaf.NotAfter) < 72 h`); with the 7-day lifetime that is about 4 days after
  issue, after the coordinator's 3.5-day "due" point. A failed renewal is retried at the next
  30 s tick (error recorded, no other backoff; see the §3.1 interop note for 429s).
- **New in v0.4.1:** the client also renews at the next 30 s tick when its map's `self.fqdn` is
  non-empty and not among the leaf's DNS SANs (the node was renamed), so the coordinator retires
  the old-name certificates promptly (§7 step 3.3) (`client/daemon/daemon.go:810-816`).
- A client also renews on a 409 from sync (§6.1).
- On success the v0.5.6 client checks that `cert_chain` is non-empty, that `cert_chain[0]`
  parses, and that its public key equals the current leaf's (else
  `renewal returned a certificate for another key`, nothing stored). It then MUST: replace its
  stored chain with `cert_chain`, set its stored FQDN to the leaf's first DNS SAN (it changes on
  demotion or rename), persist state, and use the new chain for all subsequent connections
  (v0.5.6 builds a new pinned HTTP client; connections with the old certificate get 401). **New
  in v0.5.6:** it then makes every relay register again over a new connection before the old one
  closes (07 §11.2), so relays dropping registrations made with a just-retired certificate don't
  interrupt relayed traffic (`client/daemon/daemon.go:826-869`).
- The relay daemon's renewal (hourly check, same 3-day threshold, also on a 409 from relay sync)
  is in 08 §4.6 and §9; unlike the client, the v0.5.6 relay (unchanged from v0.2.x) keeps its
  pooled connection after renewing and then gets 401 (08 §4.6 interop note).

**Interop note (mixed versions):** v0.2.x clients and relays use the same 3-day threshold, so
the "not due" 429 does not affect them in normal operation. A client that renews earlier (e.g.
on every start) gets 429 until 3.5 days before expiry and must keep using its current
certificate. A renamed node is never told to renew (no 409, 13 §13.6.4); a v0.5.6 client renews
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
exposed tranches, 180 days otherwise, `server/coord/netmap.go:293-298`) is not active: it
receives quarantined maps and 403 on renewal until an admin action re-authorizes it (13).

---

## 8. `POST /api/v1/node/service-cert`

Issues a TLS server certificate for `<name>.<node fqdn>` to the calling node only.

Request `ServiceCertRequest` (`core/api/api.go:358-362`):

| JSON | Type | Encoding | Required | Meaning |
|---|---|---|---|---|
| `name` | string | — | yes | one DNS label: 1–63 chars of `a-z`, `0-9`, inner `-`; not reserved (`core/validate/validate.go:26-41`) |
| `public_key` | bytes | base64 of PKIX (SubjectPublicKeyInfo) DER | yes | the service's public key (the v0.5.6 client generates ECDSA P-256) |

Processing (`server/coord/nodeapi.go:363-415`): 429 from the per-node rate limit (§3.1:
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
v0.5.6 zeropoint refuses an upstream presenting it (11). v0.2.x issued without a commit and the
certificate could not be revoked.

Response 200: `CertResponse` (§7). The v0.5.6 client checks that the chain is non-empty, that
the leaf parses, has a DNS SAN and carries the key it generated (else `coordinator returned a
certificate for another name or key`) (`client/daemon/daemon.go:1193-1230`). No renewal is
performed by the daemon; callers re-run `subspace cert` (12).

---

## 9. Backward compatibility (v0.1.x, v0.2.x)

- The coordinator never requires any `SyncRequest` field: absent ports are 0, absent
  lists empty, absent `ssh_host_legacy` false. A peer that has not synced since the coordinator
  process started has no live state; it still appears in maps but without `endpoints`, with
  `pq_port` 0 and no `client_version` (04 §7.4). A v0.5.6 client sends such a peer
  authenticated PQ Inits, as v0.5.4 and v0.5.5 clients do; v0.2.1 – v0.5.3 clients picked
  the v1 exchange, which v0.5.5 removed, and v0.2.0 clients the current one without
  authentication (06 §7.2, §10.1).
- **Changed in v0.5.5:** a client that reports a release below `v0.2.0` in `client_version`
  is still served by the coordinator like any other, but peers on v0.5.5 or later no longer
  establish a PQ PSK with it: clients of that age speak only the removed v1 exchange
  (06 §10.2).
- A v0.2.x/v0.5.6 client tolerates maps from a coordinator that does not send
  `self.public_addr` (v0.1.0): endpoint choice falls back to "first public candidate"
  (04 §12.4) (`client/daemon/endpoint_test.go`).
- v0.5.6 adds no new required request fields. New optional fields: `fingerprint` (enroll start
  response), `ssh_host_legacy` (sync request), `fqdn` (SSH host response), `revoked_serials`
  (gate config, relay sync). New statuses: 429 (rate limits, renewal not due), 421 (only with
  `-node-api-mesh-only`), 409 `calling node has no mesh address` on `ssh-cert`. The v0.1.x
  sources were not examined (Open question 1).
- **Coordinator first.** v0.2.x clients and relays work with a v0.5.6 coordinator (unless
  `-node-api-mesh-only` is on, §2.1). v0.5.6 clients and relays need a v0.3.x coordinator for
  everything after enrollment (mesh TLS, §2.1).
- A v0.5.6 coordinator stores `client_version` and `datapath` only when well-formed (§5.3);
  odd values from third-party clients become `""` (peers then treat the version as unknown, 06).

---

## 10. Open questions

1. The exact request/response differences of the live v0.1.0 coordinator and v0.1.x
   clients are not derivable from the v0.5.6 snapshot.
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
  certificates. v0.5.6 does this through `revoked_serials` (node certificate and unexpired
  service certificates of every inactive node, plus certificates retired by transfer or
  demotion): zeropoint refuses such upstream certificates, relays refuse such registrations, and
  v0.5.6 nodes refuse relays presenting them. Node certificates are also rejected by the
  coordinator through the §2.3/§2.2 status checks. Since v0.4.0 deleted nodes are covered too
  (Open question 2).
- docs/spec.md §3 says clients that miss an update fail closed once their lease expires;
  v0.5.6 does so, but also lets leases expire in an idle mesh (§5.5 Interop note).
- docs/spec.md §5 describes the mesh TLS name and `-node-api-mesh-only` as implemented (§2.1).
  It says the mesh certificate is "renewed automatically"; v0.5.6 re-issues it when a third of
  its 30-day lifetime is left, and on every restart.
