<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 03 — Node API (`/api/v1/...`)

Release: **v0.2.1** (snapshot commit 0193685). Copyright (c) 2026, Mirae Research.

This document specifies every HTTP endpoint a node (client daemon `subspace`, the relay
binary, or a zeropoint host's daemon) calls on the coordinator (`hyperspace`). It fixes
the transport, the authentication rules, each request and response body, every status
code, the long-poll semantics of `node/sync`, map versions and leases, and the client's
retry, backoff and timeout behaviour.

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
  (plain `json.Unmarshal`, no `DisallowUnknownFields`) (`server/coord/nodeapi.go:50-56`,
  `client/control/control.go:92`). Implementations MUST ignore unknown fields so that
  later releases can add fields.
- Identifiers: node, user and tranche ids are 26-character lowercase RFC 4648 base32
  strings without padding (16 random bytes) (`server/db/db.go:113-119`). Clients MUST
  treat them as opaque strings.
- Placeholder names: `control_host`, `mesh_domain`, `gate_domain`, `relay_domain` as in
  [00-overview.md](00-overview.md).

---

## 2. Transport

### 2.1 TLS

- The node API is served on the same HTTPS listener as the web UI, at
  `https://control_host/` (default port 443) (`server/cmd/hyperspace/main.go:325-375`).
- The coordinator MUST offer TLS ≥ 1.2 and ALPN `h2` and `http/1.1`
  (`server/cmd/hyperspace/main.go:333`). The server certificate is a publicly trusted
  certificate for `control_host` (ACME or operator-supplied); see 01-pki.md.
- A client MUST verify the server certificate against the system roots, optionally
  extended with one operator-supplied CA file (`--ca` at enrollment, stored in client
  state as `CAFile`) (`client/control/control.go:40-55`). The v0.2.1 client sets TLS
  MinVersion 1.2 and `ForceAttemptHTTP2: true` (`client/control/control.go:41,60`).
- **Map authenticity does not rest on TLS.** Every network map is signed with the
  coordinator's Ed25519 identity key that the node pinned at enrollment (§5.6). The control
  host's name and TLS certificate may change without re-enrollment.

### 2.2 Client certificates (mTLS)

- The coordinator's TLS config MUST use client-auth mode "verify if given" with the
  **mesh root CA** as the only client CA (`server/coord/pem.go:18-21`): the server sends a
  CertificateRequest listing the root's subject, accepts connections without a client
  certificate (browsers, enrollment), and **verifies any certificate that is presented**
  during the handshake.
- A node MUST present its node identity certificate chain `[leaf, tranche intermediate]`
  (exactly the `cert_chain` it received from enrollment or renewal) with its ECDSA P-256
  identity key (`client/daemon/daemon.go:274-287`). The intermediate MUST be sent; the
  server only holds the root.
- **Interop note:** because verification happens in the TLS handshake, a presented
  certificate that is expired, not yet valid, not chained to the root, or lacks the
  `clientAuth` EKU makes the **handshake fail** (TLS alert, no HTTP response) rather than
  produce a 401. A client whose leaf has expired can therefore not renew; it must
  re-enroll (§7.3).
- Enrollment endpoints and `GET /api/v1/root.pem` are called *without* a client
  certificate (the v0.2.1 client uses a separate `control.Client` with no certificate for
  enrollment, `client/daemon/daemon.go:708`).

### 2.3 Node authentication (`nodeAuth`)

Every endpoint marked "node" in §4 runs this check before its handler
(`server/coord/nodeapi.go:113-138`). The coordinator MUST implement it exactly:

1. If the request carries no verified peer certificate → **401** `{"error":"node certificate required"}`.
2. Verify `PeerCertificates[0]` against the root pool with `PeerCertificates[1:]` as
   intermediates, at the coordinator's current time, requiring EKU `clientAuth`; then parse
   the node identity from the subject (Organization exactly `["subspace node"]`,
   `serialNumber` = node id, OU `owner=<user id>`, OU `tranche=<tranche id>`; all three
   non-empty) (`server/ca/ca.go:466-480`, `core/api/api.go:382-398`). On failure → **401**
   `{"error":"node certificate not valid"}`.
3. Look the node up by the subject's node id. If it does not exist, **or** the stored
   `node_cert_serial` is not equal to the leaf serial rendered as lowercase hex without
   leading zeros (Go `big.Int.Text(16)`) → **401**
   `{"error":"node certificate revoked or node deleted"}`. Only the most recently issued
   node certificate of a node is ever accepted; enrollment and every renewal retire all
   earlier ones.
4. Otherwise the caller is authenticated. Compute **strict** := the stored node's
   `owner_user_id` equals the certificate's `owner=` **and** its `tranche_id` equals the
   certificate's `tranche=`. Strict is false after an admin transfers the node to another
   owner or demotes it to another tranche (the stored serial still matches).

`nodeAuth` does **not** look at node status, owner status or key expiry. Those are
checked per endpoint (§4).

Node status effects ("active" means `policy.Snapshot.Active`: node status `active`, owner
exists with status `active`, and coordinator time strictly before `key_expires_at`;
`core/policy/policy.go:125-131`):

| Caller state | sync | renew | service-cert | ssh-cert / ssh-host-cert / gate | release, release files |
|---|---|---|---|---|---|
| active, strict | 200 full map / 204 | 200 | 200 | per 09/11 | per 10 |
| not active (quarantined, disabled, owner suspended, key expired), strict | 200 **quarantined map** / 204 | 403 | 403 | 403 | allowed (per 10) |
| not strict (transferred/demoted) | **409** | 200 if active, else 403 | 409 | 409 | allowed |
| relay-tranche node | **403** | 200/403 | 403 | per 09/11 | allowed |
| deleted, or superseded serial | 401 | 401 | 401 | 401 | 401 |

---

## 3. Common request/response handling

- **Methods and routing.** Routes are registered with Go 1.22+ `http.ServeMux` method
  patterns (`server/coord/nodeapi.go:25-38`). A request to a known path with the wrong
  method gets **405** with an `Allow` header and the plain-text body
  `Method Not Allowed`; an unknown path gets **404** with plain-text
  `404 page not found`. These bodies are not JSON.
- **Request bodies.** The coordinator reads at most `MaxRequestBody` = 1 048 576 bytes
  (1 MiB) of the body (`core/api/api.go:45`, `server/coord/nodeapi.go:50-56`). A longer body
  is **silently truncated**, which then fails JSON parsing → 400. An empty body also fails
  parsing → 400 on endpoints that read a body. `Content-Type` is not checked; clients
  SHOULD send `Content-Type: application/json` (the v0.2.1 client does,
  `client/control/control.go:82`).
- **Success bodies** are a single JSON value followed by a newline (Go
  `json.Encoder.Encode`), `Content-Type: application/json`
  (`server/coord/nodeapi.go:40-44`).
- **Error bodies** (every non-2xx produced by the node API itself) are
  `Content-Type: application/json` with

  | JSON | Type | Required | Meaning |
  |---|---|---|---|
  | `error` | string | yes | human-readable message; not a stable machine code |

  (`core/api/api.go:357-359`, `server/coord/nodeapi.go:46-48`). Clients MUST branch on the
  HTTP status, not on the message text.
- **Headers on every response** (added by the web layer, `server/web/web.go:121-133`):
  `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store`, `Cross-Origin-Opener-Policy: same-origin`,
  `Permissions-Policy`, and `Strict-Transport-Security: max-age=63072000` when the origin
  is HTTPS. Informative for clients.
- **Server timeouts:** `ReadHeaderTimeout` 10 s, `IdleTimeout` 2 min; no read/write
  timeout (long-polls hold the response open) (`server/cmd/hyperspace/main.go:325`).
- **Rate limiting:** v0.2.1 applies **no** rate limiting, concurrency limit or per-node
  quota to node API endpoints. Clients MUST still follow the backoff in §6.
- **Response size limits on the client:** the v0.2.1 client reads at most 4 MiB
  (4 194 304 bytes) of any JSON response (`client/control/control.go:88`) and 1 MiB for
  `ssh-cert` (`client/control/control.go:192`). A coordinator MUST keep a signed map
  response under 4 MiB; a larger one is truncated and fails to parse on the client, which
  then backs off and retries forever (§6).

---

## 4. Endpoint index

| Method | Path | Auth | Request | Success | Other statuses | Spec |
|---|---|---|---|---|---|---|
| POST | `/api/v1/enroll/start` | none | `EnrollStart` | 200 `EnrollStartResponse` | 400 | 02 |
| POST | `/api/v1/enroll/poll` | none | `EnrollPoll` | 200 `EnrollResult` | 202 pending, 403 denied, 410 expired/unknown, 400, 500 | 02 |
| GET | `/api/v1/root.pem` | none | — | 200 PEM (`application/x-pem-file`) | — | 01/02 |
| POST | `/api/v1/node/sync` | node, strict | `SyncRequest` | 200 `SignedNetMap`; 204 | 400, 401, 403, 409, 500 | **§5** |
| POST | `/api/v1/node/renew` | node (strict not required) | `{}` (ignored) | 200 `CertResponse` | 401, 403 | **§7** |
| POST | `/api/v1/node/service-cert` | node, strict | `ServiceCertRequest` | 200 `CertResponse` | 400, 401, 403, 409 | **§8** |
| POST | `/api/v1/node/ssh-cert` | node, strict | `SSHCertRequest` | 200 `SSHCertResponse` | **428** touch needed, 400, 401, 403, 409, 500 | 09 |
| POST | `/api/v1/node/ssh-host-cert` | node, strict | `SSHHostRequest` | 200 `SSHHostResponse` | 400, 401, 403, 409, 500 | 09 |
| POST | `/api/v1/node/gate` | node, strict, gate tranche | `{}` (ignored) | 200 `GateConfig` | 401, 403, 409, 503 | 11 |
| POST | `/api/v1/node/release` | node | `{}` (ignored) | 200 `ReleaseResponse` | 401, 404 none published, 500 | 10 |
| GET | `/api/v1/node/release/{version}/{platform}/{name}` | node | — | 200 binary (`application/octet-stream`; Go `http.ServeContent`, so also 206 for `Range`, 304 for `If-Modified-Since`/`If-None-Match`, 416, and `HEAD`) | 401, 404 | 10 |
| POST | `/api/v1/relay/sync` | node, strict, relay tranche | `RelaySyncRequest` | 200 `RelaySyncResponse`; 204 | 400, 401, 403, 409, 503 | 08 |

Sources: `server/coord/nodeapi.go:25-38`, `core/api/api.go:32-48,254,435`; handlers in
`server/coord/{nodeapi,ssh,gate,release,relay}.go`. Status details for referenced
endpoints, for the index only:

- `ssh-cert` (`server/coord/ssh.go:82-198`): 409 not strict; 400 malformed JSON or bad
  `public_key`; 403 target unknown/not visible, policy denies, or principal not granted;
  **428** with an `SSHCertResponse` carrying `approve_url` and `approval` when a key touch
  is required and not yet approved (this 428 body is *not* an error object); 500 CA
  missing or signing failure.
- `ssh-host-cert` (`server/coord/ssh.go:202-255`): 409; 400 malformed or bad host key;
  403 node not active; 500 CA missing/signing.
- `gate` (`server/coord/gate.go:48-96`): 409; 503 `route assertion key not ready`;
  403 unless the caller is an **active** node in a **gate** tranche. Its `version` field
  uses the same counter as map versions (§5.5) and its lease is 10 min
  (`server/coord/gate.go:22`).
- `release` / release files (`server/coord/release.go:213-248`): no strict or status
  check beyond `nodeAuth`; 404 when nothing is published or the file is not found.
- `relay/sync` (`server/coord/relay.go:209-263`): 409; 503 `relay ticket key not ready`;
  400; 403 unless an active relay; long-poll identical in shape to §5.4 but answers when
  `version != known_version` (not `>`).

---

## 5. `POST /api/v1/node/sync`

The node's long-poll for its network map. It doubles as the node's state report
(endpoints, ports, observed peer addresses, versions).

### 5.1 Request: `SyncRequest` (`core/api/api.go:101-123`)

| JSON | Type | Encoding | Presence | Meaning |
|---|---|---|---|---|
| `known_version` | uint64 | number | always | `version` of the map the node currently applies; `0` = none |
| `endpoints` | []AddrPort | strings | omitempty | the node's own local candidate addresses, **in preference order** |
| `wg_port` | uint16 | number | always | the node's WireGuard UDP listen port |
| `pq_port` | uint16 | number | always | the node's PQ-exchange UDP port (v0.2.1 client: `wg_port + 1`) |
| `ssh_port` | uint16 | number | omitempty | port of the daemon's managed sshd on the mesh address; 0/absent = not running |
| `observed` | []ObservedEndpoint | objects | omitempty | where this node currently sees its peers (§5.2) |
| `mapped` | []AddrPort | strings | omitempty | this node's public mapping(s) as relays echo them (userspace datapath only) |
| `nat` | string | — | omitempty | `""`, `"none"`, `"endpoint-independent"`, `"symmetric"`, `"unknown"` |
| `client_version` | string | — | always | the client release, e.g. `"v0.2.0"` |
| `datapath` | string | — | always | `"kernel"` or `"userspace"` |
| `os` | string | — | always | Go `GOOS`, e.g. `"linux"`, `"darwin"` |
| `arch` | string | — | always | Go `GOARCH`, e.g. `"amd64"`, `"arm64"` |

`ObservedEndpoint` (`core/api/api.go:536-539`):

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
  "client_version": "v0.2.0",
  "datapath": "kernel",
  "os": "linux",
  "arch": "arm64"
}
```

### 5.2 What a client sends (v0.2.1 behaviour; normative where marked)

Recomputed on every iteration of the sync loop (`client/daemon/daemon.go:320-324`):

- `endpoints`: every address on every interface that is up and not loopback, excluding
  link-local, `100.64.0.0/10` (CGNAT/Tailscale) and IPv4 `/32` (point-to-point tunnel)
  addresses, each paired with `wg_port`; the address the OS uses as the source for the
  default route (UDP "connect" to `192.0.2.1:9`) is moved to the front; then the list is
  cut to **8** entries (`client/daemon/daemon.go:535-576,1167-1174`). Order is the node's
  preference and the coordinator preserves it (§5.3).
- `observed`: for each WireGuard peer whose current endpoint is valid, not a relay
  virtual address, not loopback, and whose last handshake is at most **150 s** ago, one
  entry `{peer: <node id from the current map>, addr: <that endpoint>}`
  (`client/daemon/daemon.go:1148-1163`).
- `mapped` and `nat`: only on the userspace datapath (from relay echoes, see 07)
  (`client/daemon/daemon.go:322-324`).
- `ssh_port`: the managed sshd's current port, 0 if not running.
- A client SHOULD emit `observed` in a canonical order (for example sorted by `peer`,
  then `addr`). **Interop note:** the v0.2.1 client iterates a Go map, so the order is
  random; because the coordinator compares lists order-sensitively (§5.3), a node with two
  or more live peers causes spurious version bumps on many syncs, which wake every
  long-poll in the mesh. This is harmless for correctness but generates extra map traffic.

### 5.3 Coordinator processing (`server/coord/nodeapi.go:143-192`)

In this order:

1. If not strict → **409** `{"error":"node identity changed; renew the node certificate"}`
   (body not read).
2. Parse the body (§3) → **400** `{"error":"malformed request"}` on failure.
3. If the caller's node is in the relay tranche → **403**
   `{"error":"relays are not mesh peers; use /api/v1/relay/sync"}`.
4. Build the node's live state and store it **in memory only** (not in the persistent
   store, not audited) (`server/coord/coord.go:62-75`):
   - `wg_port`, `pq_port`, `ssh_port`, `client_version`, `datapath` copied; `last_seen` = now.
   - `nat`: kept only if one of `none`, `endpoint-independent`, `symmetric`, `unknown`;
     anything else becomes `""` (`server/coord/nodeapi.go:237-243`).
   - `endpoints`: each entry kept if `IsValid()` (a valid IP; **port 0 is not rejected**),
     not already present, and fewer than **16** kept so far; order preserved
     (`server/coord/netmap.go:21`).
   - `observed`: for each entry, the address is unmapped (`::ffff:a.b.c.d` → `a.b.c.d`);
     it is dropped if `peer` is empty, equals the caller's own id, the address is not
     *usable* (below), it duplicates an earlier kept entry, or **64** are already kept.
     Unknown peer ids are kept here and filtered later (04 §6.2).
   - `mapped`: each entry kept if usable, not a duplicate, and fewer than **8** kept
     (not unmapped).
   - *Usable* (`server/coord/nodeapi.go:231-234`): valid, port ≠ 0, and the IP is not
     unspecified, multicast, loopback, or link-local unicast.
   - `public`: the IP part of the TCP peer address of this request (`RemoteAddr`),
     unmapped. This is the node's NAT's public address when behind NAT. It is exposed to
     the node as `self.public_addr` and to peers as a candidate (04 §6.3). A coordinator
     behind a TCP/TLS-terminating proxy would see the proxy instead; v0.2.1 terminates TLS
     itself.
5. Replace the node's live state. If anything other than `last_seen`, `mapped`, `nat` and
   `datapath` changed compared with the previous state (or there was none), increment the
   **live-state counter** and wake every waiting long-poll
   (`server/coord/coord.go:290-303`). The comparison is order-sensitive for `endpoints`
   and `observed`.
6. Long-poll (§5.4).

### 5.4 Long-poll semantics

```
deadline := now + LongPoll            (LongPoll = 55 s, api.DefaultLongPoll)
loop:
    ver := version()                  (§5.5)
    if ver != known_version:
        build the node's map at version ver, sign it, reply 200 SignedNetMap
    wait for: any store commit | any live-state change | deadline | client gone
        deadline   → reply 204 No Content (empty body)
        client gone → return without a response
```

(`server/coord/nodeapi.go:194-226`, `core/api/api.go:46`)

- The coordinator MUST answer immediately when `ver != known_version`; in particular
  `known_version = 0` always gets a map at once, a node whose own report changed its
  live state (step 5) gets a map at once, because that report raised `ver`, and a node
  holding a version issued before a coordinator restart gets the current map at once.
- The comparison is **inequality** (v0.2.1; v0.2.0 used strictly greater, see §5.5)
  (`server/coord/nodeapi.go:198-200`).
- Any wake-up re-evaluates. Versions are mesh-global, so a change anywhere (any store
  commit, any node's live-state change) wakes every waiting node and each gets a freshly
  built map, even if its own content is unchanged apart from `issued`, `lease_expires`
  and tickets.
- 204 means "no different map". It carries no body.
- `LongPoll` MUST be below the client's response-header timeout (70 s in v0.2.1, §6.4);
  v0.2.1 uses 55 s and it is not configurable.
- **500** `{"error":"..."}` if building or signing the map fails (e.g. the node was
  deleted between authentication and build: `"node not found"`; or ticket signing fails).

### 5.5 Map versions

- `version()` = *store sequence number* + *live-state counter*
  (`server/coord/coord.go:317-322`). The store sequence is the persistent commit counter
  of the coordinator's write-ahead log (it increments on **every** commit: admin actions,
  sign-ins, enrollments, renewals, SSH certificate log entries, …)
  (`server/store/store.go:232-245,328-372`). The live-state counter is in memory; since v0.2.1 it
  starts at the coordinator's wall clock in **Unix milliseconds** when the process starts
  (`server/coord/coord.go:81-85`), so in practice versions keep growing across restarts (the
  new start value exceeds the old one by the milliseconds elapsed, which outweighs the
  live-state increments the previous process made, unless it made more than one per
  millisecond on average or the clock stepped back).
- Within one coordinator process both summands only grow, so versions are strictly
  increasing across the maps a node receives. A map's `version` is the value of `version()`
  at build time.
- The version is global, not per node; two nodes' maps of the same version are built from
  the same store state and live state.
- A client MUST treat `version` as opaque except for echoing it as `known_version`. The
  v0.2.0 and v0.2.1 clients apply any verified map regardless of its version (no monotonicity check)
  (`client/daemon/daemon.go:339-351`).
- **Restart behavior (changed in v0.2.1):** because the live-state counter starts at the
  clock and the long-poll answers any version difference, a node holding a map from before a
  coordinator restart receives the current map on its next sync. **Interop note:** v0.2.0
  coordinators started the counter at 0 and answered only `ver > known_version`, so nodes
  could stall with stale maps after a restart (see the v0.2.0 contract). Versions may still
  go *down* if the coordinator's clock steps backwards across a restart; v0.2.1 coordinators
  answer anyway, and v0.2.0/v0.2.1 clients apply any verified map regardless of version.
  A replacement coordinator MUST answer whenever its current version differs from
  `known_version` and SHOULD keep versions increasing across restarts.
- **Interop note (idle lease):** the coordinator only sends a map when the version
  changes; it never re-issues a map just because the lease is ageing. In a mesh where no
  commit and no live-state change happens for 24 h, every client's lease expires; a
  client whose map has peers fails closed (removes all peers) and sends `known_version: 0` on its next poll,
  which restores service within roughly one long-poll period (≤ ~85 s). A coordinator
  SHOULD re-issue a map (answer the poll) when the newest map it sent that node is older
  than half the lease; v0.2.0 and v0.2.1 clients accept such a map.

### 5.6 Response 200: `SignedNetMap` (`core/api/api.go:126-155`)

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
   (`client/daemon/daemon.go:341-345`).

A rejected map MUST NOT be applied. (v0.2.1 records the error
`received a network map not signed by the pinned coordinator key; ignoring it` and polls
again; see the §6.1 interop notes for the retry quirk.)

Example (payload abbreviated):

```json
{"payload":"eyJ2ZXJzaW9uIjo0MTgyLCJpc3N1ZWQiOiIyMDI2LTExLTIwVDAzOjA0OjA1LjEyMzQ1NloiLC4uLn0=","sig":"q8C3…(88 chars)…=="}
```

### 5.7 Response summary

| Status | Body | When |
|---|---|---|
| 200 | `SignedNetMap` | a map with `version != known_version` (immediately, or when a change arrives before the deadline) |
| 204 | none | 55 s passed with the version still equal to `known_version` |
| 400 | error | body not valid JSON for `SyncRequest` (including empty or >1 MiB) |
| 401 | error | §2.3 steps 1–3 |
| 403 | error | caller is a relay-tranche node |
| 409 | error | caller not strict (owner or tranche changed) |
| 500 | error | map build or signing failed |
| (TLS failure) | — | presented certificate fails handshake verification (§2.2) |

A non-active (quarantined, disabled, owner-suspended or key-expired) node is **not**
refused: it gets 200 with a map whose `quarantined` is `true` and which has no peers,
relays or tickets (04 §7.3). Its sync still updates its live state.

---

## 6. Client sync loop (normative for interop where marked)

Source: `client/daemon/daemon.go:310-378`.

### 6.1 Loop

```
backoff := 1 s
while running:
    known := current map's version, or 0 if none
    POST /api/v1/node/sync {known_version: known, ...}  (cancellable, see 6.5)
    200 → verify (5.6); on success apply (04 §12), persist the SignedNetMap, backoff := 1 s, loop at once
          on verify failure: record error, loop at once (no backoff)
    204 → backoff := 1 s, loop at once
    409 → POST /api/v1/node/renew (§7); on failure record the error; loop at once
    401 → fail closed: apply an empty map {lease_expires: now}; record
          "the coordinator rejected this node (revoked or deleted); ..."; STOP the sync loop
    anything else (network error, TLS failure, 400, 403, 500, truncated body) →
          record error, sleep backoff, backoff := min(2·backoff, 60 s)
```

- A client MUST fail closed on 401 (remove all peers and stop using relays). It MUST NOT
  keep polling with the rejected certificate in a tight loop.
- A client MUST back off exponentially on errors; v0.2.1 uses 1 s doubling to a cap of
  60 s, no jitter.
- After 200 or 204 the next poll starts immediately.

**Interop notes (v0.2.1 client quirks):**

- On 409 followed by a failing renewal (e.g. 403 because the node is also not active), the
  v0.2.1 client re-polls immediately without backoff, producing a tight 409/403 loop until
  the condition changes. A coordinator SHOULD tolerate this; a new client SHOULD back off.
- On a map that fails verification, the v0.2.1 client re-polls immediately with the same
  `known_version`, so the coordinator answers at once again: a tight loop. A new client
  SHOULD apply the error backoff.

### 6.2 Persistence and restart

- After applying a verified map the client persists the `SignedNetMap` (not the decoded
  map) in its state file (`client/daemon/daemon.go:347-350`; layout in 12).
- When the tunnel comes up, the client re-verifies the persisted map against the pinned
  key and, **if its lease has not expired**, applies it immediately, before contacting the
  coordinator; its version becomes the first `known_version`
  (`client/daemon/daemon.go:259-265`). (This path does not re-check `self.node_id`.)

### 6.3 Lease enforcement (fail closed)

- `lease_expires` = `issued` + `NetMapLeaseValid` (24 h) (`core/api/api.go:47`,
  `server/coord/netmap.go:50`).
- A client MUST NOT configure peers, relays or tickets from a map whose `lease_expires` is
  not in the future at apply time, and MUST remove all peers once the lease of the applied
  map passes (`client/daemon/daemon.go:411,449,632-642`).
- v0.2.1 checks every **30 s**; if the applied map's lease has passed and it still has
  peers, it applies a replacement map `{self: <old self>, lease_expires: <old lease>}`
  (version 0, no peers, no inbound rules, no relays, no tickets). Consequences that are
  part of the observable contract:
  - the next poll sends `known_version: 0`, so any reachable coordinator answers with a
    fresh map immediately (after the currently outstanding poll returns, ≤ 55 s);
  - the inbound filter becomes empty (nothing new admitted);
  - **Interop note:** mesh DNS keeps answering from the last map's records, because the
    replacement map has an empty `mesh_domain` and the DNS stub is only updated from maps
    with a non-empty `mesh_domain` (`client/daemon/daemon.go:468`). The same holds for the
    401 path.

### 6.4 Timeouts (v0.2.1 client)

| Call | Timeout | Source |
|---|---|---|
| any request: total (`http.Client.Timeout`) | 75 s (`DefaultLongPoll` + 20 s) | `client/control/control.go:62` |
| response headers (`ResponseHeaderTimeout`) | 70 s (`DefaultLongPoll` + 15 s) | `client/control/control.go:61` |
| idle keep-alive connection | 90 s | `client/control/control.go:60` |
| `enroll/start` | 15 s | `client/daemon/daemon.go:730` |
| `enroll/poll` | until `expires_at` of the enrollment, every `interval` s (min 1) | `client/daemon/daemon.go:772-776` |
| `service-cert`, `ssh-cert`, `ssh-host-cert`, `gate` | 20 s | `client/daemon/daemon.go:993,1026,1037,1048` |
| `renew`, `sync` | no extra deadline (75 s total) | — |
| `release` + file download | 5 min context, capped by the 75 s client timeout per request | `client/daemon/update.go:44` |

A coordinator MUST answer a sync within 70 s of receiving the request headers (55 s
long-poll plus build time). The relay's coordinator client uses the same timeouts
(`relay/coordclient/coordclient.go:61-62`).

### 6.5 Early re-poll

When the local managed-sshd port changes, the client cancels the outstanding sync request
and immediately sends a new one with the new `ssh_port` (`client/daemon/daemon.go:325-338,602-606`).
The coordinator sees a closed connection and must simply drop the waiting request.

---

## 7. `POST /api/v1/node/renew`

Issues a fresh node identity certificate for the **same identity key** (the public key of
the presented leaf), with the node's *current* owner, tranche and FQDN.

Request: any body; the coordinator does not read it. The v0.2.1 client sends `{}`
(`api.RenewRequest`, `core/api/api.go:354`).

Processing (`server/coord/nodeapi.go:247-271`), one store transaction:

1. `nodeAuth` (strict **not** required: this is how a transferred or demoted node moves
   into its new identity).
2. Load the node and its tranche; if missing → 403 `{"error":"node not found"}`.
3. If the node is not active (§2.3) → **403** `{"error":"node is not active"}`.
4. Issue a node certificate: subject from `(node id, owner id, tranche id)` and the
   current FQDN `<node>.<tranche>.<mesh_domain>`; key = the presented leaf's public key;
   issued by the tranche's current intermediate; validity `now − 5 min` to
   `min(now + 7 days, intermediate NotAfter)` (`server/ca/ca.go:59-60,405-421`; profile in
   01). Any CA error → 403 with its message.
5. Store the new serial as `node_cert_serial` (this retires the presented certificate at
   once: further requests with it get 401) and commit (audit action `node.renew`, actor
   `{user: owner id, host: "node:<node id>"}`). The commit raises the store sequence, so
   every node's long-poll wakes (§5.4).

Response 200 `CertResponse` (`core/api/api.go:348-351`):

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `cert_chain` | [][]byte | array of base64 DER | `[leaf, intermediate]` |
| `not_after` | time | RFC 3339 | the leaf's NotAfter |

All errors in steps 2–4 are 403 (not 404/500).

### 7.1 Client renewal timing (`client/daemon/daemon.go:632-681`)

- A client MUST renew before its leaf expires. v0.2.1 checks every **30 s** and renews when
  less than **3 days** remain (`time.Until(leaf.NotAfter) < 72 h`); with the 7-day
  lifetime that is about 4 days after issue. A failed renewal is retried at the next 30 s
  tick (error recorded, no other backoff).
- A client also renews on a 409 from sync (§6.1).
- On success the client MUST: replace its stored chain with `cert_chain`, set its stored
  FQDN to the leaf's first DNS SAN (it changes on demotion or rename), persist state, and
  use the new chain for all subsequent connections (v0.2.1 builds a new HTTP client;
  connections with the old certificate get 401) (`client/daemon/daemon.go:665-680`).
- The relay daemon's renewal (hourly check, same 3-day threshold, also on a 409 from relay sync)
  is in 08 §4.6 and §9; unlike the client, the v0.2.1 relay keeps its pooled connection after
  renewing and then gets 401 (08 §4.6 interop note).

### 7.2 Status summary

| Status | When |
|---|---|
| 200 | renewed |
| 401 | §2.3 |
| 403 | node missing, not active, or issuance failed |

### 7.3 Expiry and recovery (informative)

A node whose leaf expired cannot complete a TLS handshake (§2.2) and therefore cannot
renew; it must be re-enrolled (02). A node whose `key_expires_at` passed (90 days for
exposed tranches, 180 days otherwise, `server/coord/netmap.go:237-242`) is not active: it
receives quarantined maps and 403 on renewal until an admin action re-authorizes it (13).

---

## 8. `POST /api/v1/node/service-cert`

Issues a TLS server certificate for `<name>.<node fqdn>` to the calling node only.

Request `ServiceCertRequest` (`core/api/api.go:342-345`):

| JSON | Type | Encoding | Required | Meaning |
|---|---|---|---|---|
| `name` | string | — | yes | one DNS label: 1–63 chars of `a-z`, `0-9`, inner `-`; not reserved (`core/validate/validate.go:26-41`) |
| `public_key` | bytes | base64 of PKIX (SubjectPublicKeyInfo) DER | yes | the service's public key (the v0.2.1 client generates ECDSA P-256) |

Processing (`server/coord/nodeapi.go:278-322`): 409 if not strict
(`node identity changed; renew first`); 400 `malformed request`; 400 with the label error
for a bad `name`; 400 `bad public key` if the DER does not parse; 403
`node is not active`; 403 `relays get no service certificates`; 403 with the CA's message
on issuance failure. The certificate is issued by the node's tranche intermediate for DNS
name `<name>.<node>.<tranche>.<mesh_domain>`, EKU `serverAuth` only, validity
`now − 5 min` to `min(now + 7 days, intermediate NotAfter)` (`server/ca/ca.go:423-436`).
Issuance is **not** recorded in the store (no commit, no version change).

Response 200: `CertResponse` (§7). No renewal is performed by the daemon; callers re-run
`subspace cert` (12).

---

## 9. Backward compatibility (v0.1.x)

- The coordinator never requires any `SyncRequest` field: absent ports are 0, absent
  lists empty. A peer that has not synced since the coordinator process started has no
  live state; it still appears in maps but without `endpoints`, with `pq_port` 0 and no
  `client_version` (04 §7.4). v0.2.1 clients pick the v1 PQ exchange for such a peer
  (v0.2.0 clients picked v2; 06 §7.2).
- A v0.2.0/v0.2.1 client tolerates maps from a coordinator that does not send
  `self.public_addr` (v0.1.0): endpoint choice falls back to "first public candidate"
  (04 §12.4) (`client/daemon/endpoint_test.go`).
- v0.2.0 and v0.2.1 add no new required request fields and no new mandatory statuses over v0.1.x
  as far as the v0.2.1 source shows; the v0.1.x sources were not examined (Open question 1).

---

## 10. Open questions

1. The exact request/response differences of the live v0.1.0 coordinator and v0.1.x
   clients are not derivable from the v0.2.1 snapshot.
2. `RevokedSerials` in maps (04 §7.2) is not consumed by any v0.2.1 component (client,
   relay or zeropoint); whether a future component must enforce it is unspecified.
3. Which public-key algorithms `service-cert` accepts beyond what `x509.ParsePKIXPublicKey`
   parses and the CA can sign is not pinned down here (see 01).

## 11. Docs vs code

- docs/spec.md §3 "Lifecycle" says suspending a user denylists their node and service
  certificates. v0.2.1 rejects their node certificates only through §2.3/§2.2 status
  checks and lists inactive nodes' current serials in `revoked_serials`, which nothing
  consumes; service certificates of suspended users remain valid until they expire.
- docs/spec.md §3 says clients that miss an update fail closed once their lease expires;
  v0.2.1 does so, but also lets leases expire in an idle mesh (§5.5 Interop note).
