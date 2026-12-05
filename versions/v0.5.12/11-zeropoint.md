<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 11. zeropoint contracts: gate config, assertions, `/zp/authorize`, daemon `gate` call

Release: **v0.5.12** (snapshot `c0f35a3`). Citations are `path:LINE` relative to the snapshot root.

`zeropoint` is the inbound gate. It is a fourth binary that runs next to a `subspace` daemon enrolled in a **gate
tranche**. This document specifies only what the **coordinator** and the **client** must provide so that the
real v0.5.12 zeropoint works. Zeropoint's own behavior is described where it constrains the other two (marked
informative where it does not).

Changes in v0.5.11 in this chapter: `GateConfig.callback_origin`, and the coordinator's sign-in page sends its
origin (`Referrer-Policy: origin`), which zeropoint checks on the sign-in callback (§2.1, §4, §5.4); the state
cookie is bound to the gate and route by an HMAC (§4, §5.4); zeropoint answers **421** when `Host` is not the
TLS server name (§7); connection caps on both listeners (§7); more proxy identity headers are stripped (§7).

Related documents:

- Routes as policy objects, and how the target's packet filter admits the gate node on routed ports:
  `04-netmap-and-policy.md`.
- The route-assertion key, the mesh root and revoked certificate serials: `01-pki.md`, `04-netmap-and-policy.md`.
- Web sessions and sign-in (`/?next=`): `02-enrollment-and-web.md`.
- Daemon socket framing and authorization: `12-local-interfaces.md`.

---

## 1. Data flow overview (informative)

```
zeropoint ──unix socket {"cmd":"gate","known_version":N}──▶ subspace daemon ──mTLS POST /api/v1/node/gate──▶ hyperspace
          (/var/run/subspace-gate.sock; held until the configuration changes, v0.5.8)
browser ──▶ zeropoint (route, no session) ──302──▶ https://<control_host>/zp/authorize?host&return&state
        ──(sign-in)──▶ auto-POST form ──▶ https://<route host>/_zp/callback ──303──▶ <return>
zeropoint ──plain TCP (http) or TLS (https) via the mesh (WireGuard)──▶ <target mesh IP>:<port>
```

---

## 2. `POST /api/v1/node/gate`

Source: `server/coord/gate.go:50-184`, `server/coord/nodeapi.go:41`.

- **Method:** `POST`. There is no GET handler, and a GET returns 405 from the Go mux.
  Note: the path constant is named `PathGateConfig` (`core/api/api.go:674-675`).
- **Authentication:** node mTLS (`nodeAuth`). A v0.5.12 daemon reaches the coordinator under its mesh TLS name
  and trusts only the pinned mesh root (03), so the gate configuration — and with it `assertion_key` and
  `mesh_root` — is bound to the mesh root.
- **Request body** (**changed in v0.5.8**): a `GateConfigRequest` JSON object (§2.3), or nothing. The
  coordinator MUST accept an empty body, a body of white space only and `{}` (what every client before
  v0.5.8 sends) as a request without a version, answered at once. The body must arrive within 15 s and is
  read up to 1 MiB (`readBody`, `server/coord/nodeapi.go:57-89`); a body that can't be read or isn't a JSON
  object of the right shape is 400. Until v0.5.7 the body was ignored.
- **Rate limit** (**new in v0.5.7**): per node, a bucket of 20 requests refilled with one every 5 s
  (`limitGateConfig`, `server/coord/limits.go:71`). Over it: 429 with `Retry-After: <seconds>` and
  `{"error":"too many requests; try again in <N>s"}` (`server/coord/limits.go:230-244`; 03 has the limiter's
  rules). A gate that asks once every 30 s, or long-polls (§2.3), stays far below it.
- **Who may fetch:** the caller MUST meet all of these:
  - strict identity (else 409),
  - in a tranche with `gate = true`,
  - `Active` (not quarantined, disabled or key-expired; see `04`).

  Otherwise the coordinator returns 403.

Note: a tranche created with `gate` is always `exposed` (`server/coord/coord.go:321`).

| Status | Body |
|---|---|
| 200 | `GateConfig` |
| 204 | none: a long-poll (§2.3) reached its deadline and the configuration is still the one the caller named (**new in v0.5.8**) |
| 400 | `{"error":"malformed request"}`: the body didn't arrive in time or isn't a `GateConfigRequest` (**new in v0.5.8**) |
| 401 | node auth errors |
| 403 | `{"error":"only active nodes in a gate tranche get route configuration"}` |
| 409 | `{"error":"node identity changed; renew first"}` |
| 429 | `{"error":"too many requests; try again in <N>s"}` with `Retry-After: <N>`: the per-node rate limit (**new in v0.5.7**) |
| 429 | `{"error":"replaced by a newer poll from this node"}` with `Retry-After: 1`: a waiting long-poll was replaced (§2.3, **new in v0.5.8**) |
| 503 | `{"error":"route assertion key not ready"}`: no route-assertion key (`EnsureRouteKey` runs at startup, `server/cmd/hyperspace/main.go:305`) |

Checks run in this order: node authentication (401), rate limit (429), strict identity (409), route key
present (503), body (400), gate tranche and `Active` (403) (`server/coord/nodeapi.go:41`,
`server/coord/gate.go:67-104`). The last check is repeated every time a waiting long-poll wakes, so a poll
held for a node that is disabled or moved out of the gate tranche meanwhile ends with 403.

### 2.1 `GateConfig` (`core/api/api.go:717-741`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `version` | uint64 | number | identifies the configuration apart from its two times; never 0. **Changed in v0.5.8:** a digest (below), to be compared for equality only. Until v0.5.7: the coordinator's map version (store sequence + dynamic version), which grew with every change of the mesh and was for display only |
| `issued` | time | RFC 3339 nanoseconds, UTC | when issued |
| `lease_expires` | time | RFC 3339 nanoseconds, UTC | `issued + GateLease` (10 min, `server/coord/gate.go:26`, `server/coord/gate.go:146`). Zeropoint refuses **everything** after this. |
| `gate_domain` | string | | `gate_domain` deployment variable |
| `sign_in_url` | string | | `https://<control_host>/zp/authorize` |
| `assertion_key` | bytes | standard base64 (32-byte raw Ed25519 public key) | route-assertion public key |
| `mesh_root` | bytes | standard base64 of DER | mesh root CA certificate |
| `routes` | array of GateRoute | never `null`; `[]` when empty | routes this node serves |
| `callback_origin` | string | omitempty (**new in v0.5.11**) | the origin the coordinator's sign-in page posts assertions from, `https://<control_host>` (the coordinator's own origin, `server/coord/gate.go:146-148`). Zeropoint refuses a sign-in callback whose `Origin` header is anything else (§5.4). Absent from older coordinators |
| `revoked_serials` | array of string | omitempty (**new in v0.3.0**) | hex serials (lowercase, no leading zeros, Go `big.Int.Text(16)`) of mesh certificates upstreams must not present; the same list as the network map's (`revokedSerials`, `server/coord/netmap.go:489-526`, built once per mesh view, `server/coord/mesh.go:68`; see 04) |

`revoked_serials` lists, sorted and without duplicates, every unexpired certificate on record for each node
that is not `Active` (its node certificate, since v0.5.8 superseded ones included, and its service
certificates), plus every unexpired certificate revoked or retired before its expiry (issued for an owner or
tranche the node no longer has, or to a node since deleted); 01 §7 and 04 have the rules. It is the same
list for every gate, built once per change of the mesh. The coordinator MUST send it; zeropoint MUST treat an
absent list as empty (`api.NewRevokedSet`, which lowercases each entry, `core/api/api.go:743-758`).

**`version` (v0.5.8).** The coordinator MUST give two configurations the same `version` exactly when they
agree in every field other than `version`, `issued` and `lease_expires` (routes, keys, gate domain, sign-in
URL, revoked serials), whenever and by whichever coordinator process they are built, and MUST NOT send 0.
The long-poll of §2.3 and the daemon's `gate` call (§3) rely on this: a `version` that changed with time
alone would answer every poll at once, and one that didn't change with the routes would withhold them.
v0.5.12 computes it as the first 8 bytes (big-endian) of SHA-256 over the Go `encoding/json` encoding of
the `GateConfig` with `version` 0 and both times at Go's zero time, replacing a result of 0 by 1
(`server/coord/gate.go:175-182`). Zeropoint and the daemon never recompute it; they MUST compare it for
equality only and MUST NOT order versions (a newer configuration may have a smaller one). Because the digest
covers `callback_origin`, the first configuration a v0.5.12 coordinator sends has a different `version` from the
same routes under v0.5.10, so every waiting gate poll is answered once after the upgrade.

### 2.2 `GateRoute` (`core/api/api.go:694-715`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `id` | string | | route ID |
| `host` | string | | full public name `<label>.<gate_domain>` |
| `target_fqdn` | string | | target node FQDN `<node>.<tranche>.<mesh_domain>` |
| `target_ip` | netip.Addr | text (e.g. `"10.97.0.7"`) | target mesh IPv4 |
| `target_port` | uint16 | | upstream port |
| `upstream_scheme` | string | | `http` or `https` |
| `access` | string | | `public`, `user` or `mesh` |
| `paths` | []string | always present, non-empty (store validation) | path-prefix allowlist |
| `methods` | []string | omitempty | method allowlist, compared without regard to case; absent means GET and HEAD. Since v0.5.8 each is one of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` in any case (`core/model/model.go:699-700`) |
| `body_limit` | int64 | omitempty | max request body bytes; absent means unlimited |
| `rate` | string | omitempty | `N/s`, `N/m` or `N/h` requests per client; absent means zeropoint's default (20/s). Since v0.5.8 `N` is a plain decimal number above 0: digits with at most one point, no sign, exponent, `Inf` or `NaN` (`CheckRate`, `core/model/model.go:725-747`) |
| `jail` | string | omitempty | `N/<Go duration>`: `N` strikes within the duration jail a client for the duration; absent means zeropoint's default (30/10m). Since v0.5.8 `N` is a whole number above 0 (digits only) and the duration is above 0 (`CheckJail`, `core/model/model.go:749-763`) |
| `geo` | string | omitempty | country rule (non-empty means fail closed in v0.5.11) |
| `deny_anonymizers` | bool | omitempty | if true, fail closed in v0.5.12 |
| `review_at` | time | RFC 3339 nanoseconds | review date |
| `cross_origin` | bool | omitempty (**new in v0.5.8**) | on a `user` or `mesh` route: pages of other origins may send state-changing requests and open WebSockets (§7). Absent means they are refused |
| `compress` | bool | omitempty (**new in v0.5.8**) | zeropoint may gzip compressible responses the upstream sent uncompressed (§7). The coordinator sends `true` only for `access = public` routes, whatever the stored row says (`server/coord/gate.go:171-173`); zeropoint ignores it on any other route |
| `extra` | map | omitempty | never set by v0.5.12 |

**Route selection** (`server/coord/gate.go:149-174`). A route is included if all of these hold, in store order
(ascending route ID):

- `status == "active"`,
- `now < review_at`,
- its gate is this node (`gate_node_id == caller`) **or** this node's tranche (`gate_tranche_id == caller.tranche`),
- **new in v0.5.8:** its `rate`, `jail` and `methods` pass the checks in the table above (`Route.CheckRules`,
  `core/model/model.go:702-723`),
- the target node exists and is `Active`.

Routes whose target is inactive are silently omitted, so they fail closed.

**Rules that can't be read (v0.5.8).** Until v0.5.7 zeropoint read a `rate` or `jail` it couldn't parse as its
default, or as no rule at all, so a typo weakened a route. Now both sides fail closed, and a replacement MUST
do the same on its side:

- The coordinator MUST NOT store an **active** route whose rules fail the checks (a disabled one may keep
  them; `Route.Validate`, `core/model/model.go:684-691`), MUST refuse `compress` on a route that isn't
  `public` (`core/model/model.go:678-680`), and MUST leave an active route stored before v0.5.8 with such a
  rule out of every `GateConfig` until it is corrected.
- Zeropoint does not serve a route whose `rate` or `jail` it can't parse (503 `route misconfigured`), nor one
  whose `host` is not exactly one lowercase DNS label directly under a valid `gate_domain` (no table entry
  and no certificate; §7). `zeropoint routes` lists both kinds as `not served: "<host>": <reason>`.

### 2.3 Long-poll: `GateConfigRequest` (new in v0.5.8)

Source: `core/api/api.go:677-692`, `server/coord/gate.go:86-134`.

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `known_version` | uint64 | number, omitempty | `version` of the `GateConfig` the caller holds |
| `lease_expires` | time | RFC 3339, omitted when zero | `lease_expires` of that same `GateConfig`, as received |

A request **polls** when `known_version` is not 0 **and** `lease_expires` is not the zero time. Any other
request (no body, `{}`, only one of the two) is answered at once with 200 and the configuration, as before
v0.5.8.

For a polling request the coordinator builds the caller's current configuration `cfg` (with `issued` = now)
and answers **200 with `cfg` at once** if any of these holds (`server/coord/gate.go:108-112`):

- `cfg.version != known_version`: the configuration changed;
- `now >= lease_expires − 5 min` (half of `GateLease`): the lease the caller holds is half over, so it gets a
  new one;
- `lease_expires > cfg.lease_expires`: the lease named ends later than one given now would, so it is not one
  of this coordinator's.

Otherwise it holds the request and evaluates the same conditions again whenever the store changes, a route's
review date or a node's keys expire, or the named lease reaches its half. The hold ends without a configuration in three ways:

| Event | Answer |
|---|---|
| the long-poll deadline, 55 s after the request's body was read (`Coordinator.LongPoll`, `api.DefaultLongPoll`, `core/api/api.go:48`) | **204**, no body. The caller keeps what it has, lease included: a 204 does **not** extend the lease |
| another polling request from the same node arrives | **429** `replaced by a newer poll from this node`, `Retry-After: 1`. One waiting poll per gate node; the newer one wins. Requests that don't poll neither replace a waiting poll nor are replaced |
| the client goes away | nothing |

Requirements:

- The coordinator MUST decide by the `lease_expires` the caller names, not by the lease it last sent that
  node, and MUST NOT need any memory of earlier answers: an answer that was lost on the way can't be told
  from one that arrived, and a restart of the coordinator must change nothing.
- A caller that polls MUST send both fields from one and the same `GateConfig`, unchanged, and MUST treat 204
  as "still that configuration, still that lease". Because the coordinator answers with a new lease once
  the named one is half over, a caller that keeps polling always holds a lease with at least 5 minutes left,
  minus the time one answer takes.
- A caller MUST tolerate a 200 that carries the version it named (a coordinator before v0.5.8 answers every
  request that way, and a v0.5.8 one does at half of the lease) and MUST then not ask again at once: wait
  about 30 s, or pace as zeropoint does (§3, Refresh).


Example:

```json
{"version":10449310297581043718,"issued":"2026-12-04T09:00:00.123456789Z","lease_expires":"2026-12-04T09:10:00.123456789Z",
 "gate_domain":"gate.example.net","sign_in_url":"https://control.example.net/zp/authorize",
 "assertion_key":"q1b7...32 bytes...=","mesh_root":"MIIB...DER...",
 "routes":[{"id":"r_01","host":"calendar.gate.example.net","target_fqdn":"cal.cloud.mesh.example.net",
   "target_ip":"10.97.0.7","target_port":8443,"upstream_scheme":"https","access":"user",
   "paths":["/"],"review_at":"2027-05-01T00:00:00Z"}],
 "revoked_serials":["1f3a9c0e5d"]}
```

**Interop note:** since v0.5.8 `version` uses the full range of a uint64. A JSON reader that goes through
IEEE doubles (above 2^53) corrupts it and then never sees "unchanged"; parse it as a 64-bit unsigned integer.

A polling request for that configuration:

```json
{"known_version":10449310297581043718,"lease_expires":"2026-12-04T09:10:00.123456789Z"}
```

---

## 3. Client daemon `gate` socket call (normative for the client)

The client daemon MUST implement the socket command `gate`, so that zeropoint never holds the node key
(`client/daemon/socket.go:294-295`, `client/daemon/gate.go:48-104`).

**Sockets.** Since v0.3.0 the daemon answers `gate` on two Unix stream sockets (`client/daemon/daemon.go:60-82`,
`client/daemon/daemon.go:199-252`, `client/daemon/socket.go:80-98`):

| Socket | Default path | Daemon flag | Access | Commands |
|---|---|---|---|---|
| gate socket | `/var/run/subspace-gate.sock` | `-gate-socket PATH` (empty disables it) | owner root; group `-gate-group` (default `zeropoint`) with mode 0660 if that group exists and the chown succeeds, else mode 0600 | `gate` only; any other `cmd` gets `{"status":{…},"error":"this socket only answers gate"}`. No peer-credential check. |
| CLI socket | `/var/run/subspace.sock` | `-socket PATH` | group `subspace` (Linux) / `admin` (macOS), see 12 §12.2.1 | all commands; `gate` is allowed for every caller that can connect |

- v0.5.12 zeropoint uses the **gate socket** by default (`zeropoint/cmd/zeropoint/main.go:41-44`,
  `zeropoint/cmd/zeropoint/main.go:148`, `zeropoint/cmd/zeropoint/main.go:181`). A replacement client MUST serve
  `gate` on the gate socket at its default path (unless disabled by flag), and MUST keep serving it on the CLI
  socket too, for zeropoint instances started with `--socket /var/run/subspace.sock`.
- If the gate socket cannot be created, the v0.5.12 daemon logs `gate socket unavailable` and runs without it.
- The daemon removes any existing file at each path before listening, so the sockets are recreated on every
  start and after a self re-exec (`reexec`, 12 §12.2.4).

**Exchange.** Zeropoint writes one JSON object, the daemon replies with one JSON object (newline-terminated by
`json.Encoder`), and the connection is then closed.

**Request**, exactly as zeropoint sends it (`zeropoint/cmd/zeropoint/main.go:95-98`,
`zeropoint/cmd/zeropoint/main.go:124`):

```json
{"cmd":"gate"}
{"cmd":"gate","known_version":10449310297581043718}
```

`known_version` (**new in v0.5.8**, `client/daemon/socket.go:30-35`) is the `version` of the `GateConfig`
zeropoint holds. It is left out (Go `omitempty`; 0 means the same) when zeropoint wants the configuration
whatever its version: at startup, for `zeropoint routes`, and in the second half of its lease (Refresh,
below).

**Response.** The daemon's generic `Response` object (`client/daemon/socket.go:39-53`):

- `status` is always present but, for `gate`, is the Go zero `Status` (the daemon does not fill it for this op;
  12 §12.2.4); zeropoint ignores it.
- On success: `"gate": <GateConfig>`.
- **New in v0.5.8:** `"unchanged": true` and no `gate`: the configuration is still the one the request named.
  Only ever sent in answer to a request with a non-zero `known_version`.
- On failure: `"error": "<text>"` and no `gate`.

```json
{"status":{...},"gate":{"version":10449310297581043718,"issued":"...","lease_expires":"...", ... }}
{"status":{...},"unchanged":true}
{"status":{...},"error":"the tunnel is down (subspace up)"}
{"status":{...},"error":"coordinator: only active nodes in a gate tranche get route configuration (HTTP 403)"}
```

Zeropoint reads only `error`, `gate` and `unchanged`, in that order (`zeropoint/cmd/zeropoint/main.go:100-143`):

- a non-empty `error` is a failure,
- otherwise a non-null `gate` is the configuration, and zeropoint takes it on even if its `version` is the
  one it named (that is how its lease is renewed),
- otherwise `unchanged: true` means it keeps what it has. Its lease is **not** extended. In answer to a
  request without `known_version` it is a failure (`zeropoint/gate/gate.go:153-157`),
- anything else is a failure (`daemon returned no gate configuration`),
- a connect failure is reported as `subspace daemon socket <path>: <err> (is zeropoint's user in the zeropoint
  group?)`.

**Timing and bounds** (**new in v0.5.8**, `client/daemon/socket.go:157-248`, `client/daemon/gate.go:16-28`):

| What | Value |
|---|---|
| Request size | at most 64 KiB; a larger one gets `{"status":{…},"error":"request too large"}` |
| Time to send the request | 10 s from accept |
| Time for the daemon to answer | 30 s; 85 s for a `gate` with a non-zero `known_version` (`gateCallWait`) |
| Connections served at once | gate socket: 8; CLI socket: 32 from group members and 16 from root, counted separately. One more gets `{"status":{…},"error":"the daemon is answering too many callers; try again in a moment"}` and is closed |
| Callers waiting for a change at once | 4, both sockets together (`maxGateWaiters`); one more is answered at once with the whole configuration |
| Zeropoint's own deadline for the call | 30 s without `known_version`, 100 s with it (`zeropoint/cmd/zeropoint/main.go:77-84`, `zeropoint/cmd/zeropoint/main.go:119-123`) |

**Daemon obligations:**

1. With no tunnel session, return `the tunnel is down (subspace up)` (`client/daemon/daemon.go:1497-1504`).
2. **Fetch at once** when the request has no `known_version` (or 0), when the daemon has not handed out a
   configuration since it started or since `logout`, when `known_version` is not the `version` of the
   configuration it handed out last, or when 4 callers already wait: `POST /api/v1/node/gate` with the node
   certificate and a body without `known_version` and `lease_expires` (v0.5.12 sends `{}`), 20 s timeout.
   Return the decoded `GateConfig` and remember it as the one handed out
   (`client/daemon/gate.go:62-74`, `client/daemon/gate.go:106-121`).
3. **Wait for a change** (**new in v0.5.8**) otherwise: long-poll the coordinator (§2.3) with `known_version`
   and `lease_expires` taken from the configuration handed out last, exactly as received, with a 75 s timeout
   (55 s hold plus 20 s). The daemon runs **one** such poll at a time and every caller that waits shares it,
   because the coordinator keeps one poll per node and ends the older with 429
   (`client/daemon/gate.go:75-82`, `client/daemon/gate.go:123-144`, `client/control/control.go:441-462`).
   Then:
   - 200: remember the new configuration as the one handed out and return it as `gate`;
   - 204: return `unchanged: true`;
   - the poll hasn't ended after 80 s: return `unchanged: true` (`client/daemon/gate.go:83-96`);
   - anything else: return the error.
4. Return the decoded `GateConfig` unchanged. Every field in §2.1 and §2.2, `revoked_serials`, `cross_origin`
   and `compress` included, must survive the round trip, and `version` must survive exactly (see the interop
   note in §2.2).
5. On non-200/204 responses, return the error text as `coordinator: <error> (HTTP <code>)`
   (`client/control/control.go:147`, `client/control/control.go:199-207`).
6. The daemon does **not** itself check that it is in a gate tranche; the coordinator enforces that.
7. `logout` forgets the configuration handed out (`client/daemon/daemon.go:1195-1197`): the next enrollment
   may be with another coordinator.

A replacement client:

- MUST accept `known_version` in the request. It MAY ignore it and answer every `gate` at once with the
  configuration, as daemons before v0.5.8 do: zeropoint then asks every `--refresh` (30 s).
- MUST NOT answer `unchanged` to a request without a non-zero `known_version`, and MUST NOT answer `unchanged`
  unless the coordinator's configuration for this node was, at some point during the call, still at the
  version named (a 204 to a poll that named it, or a poll for it still being held). In particular it MUST
  NOT answer `unchanged` from a cache without asking the coordinator: `unchanged` tells zeropoint that no
  route, key or revoked serial has changed.
- MUST answer a held call before zeropoint's 100 s deadline for it; v0.5.12 answers within 85 s.
- MUST NOT send a coordinator poll that names a version and lease from two different configurations, or a
  lease other than the one it received with that version (§2.3).

**Other client obligations to zeropoint:**

- Keep the tunnel up and the gate node's map current. Zeropoint reaches targets by dialing
  `target_ip:target_port` with ordinary sockets (5 s dial timeout), so the OS must route mesh addresses through
  the subspace interface.
- On the **target** node, admit the gate node on routed ports (see `04`).
- Give the zeropoint service user access to the gate socket: create the `zeropoint` group (or whatever
  `-gate-group` names) and put the user in it. It does not need the CLI group `subspace`.
- For `upstream_scheme = https`, the target serves a mesh **service certificate** (see `01`, `03`
  `/api/v1/node/service-cert`). Zeropoint verifies it as follows (`verifyUpstream`,
  `zeropoint/gate/proxy.go:105-129`), on every new connection and, since v0.5.8, also when a TLS session is
  resumed (`zeropoint/gate/proxy.go:87-101`):
  - the chain must verify to `mesh_root` (default `x509.Verify` options: ServerAuth EKU, current time), with the
    other presented certificates as intermediates,
  - the leaf's serial MUST NOT be in `revoked_serials` (`upstream certificate is revoked`),
  - one of the leaf's DNS SANs must equal `target_fqdn` or end with `"." + target_fqdn`.

  Since v0.5.8 a route keeps its upstream connections across refreshes for as long as its scheme, target
  address, `target_fqdn` and (for https) `mesh_root` and the set of revoked serials stay the same; a change
  of any of them starts new connections (`zeropoint/gate/proxy.go:24-55`, `zeropoint/gate/gate.go:239-246`).
  So a newly revoked serial takes effect for the next request, as before.

**Refresh (informative)** (`zeropoint/gate/gate.go:145-197`, `zeropoint/gate/gate.go:313-365`):

- Zeropoint fetches at startup and then calls the daemon again and again, at most once per `--refresh`
  (default 30 s) on average, with two calls saved up. A call the daemon held for 30 s or longer is followed
  by the next at once, so a route change reaches zeropoint when it is made; a daemon that answers at once is
  asked every 30 s, as before v0.5.8.
- It names its `version` only during the first half of the lease, measured from when the configuration
  arrived by its own clock, and only if that half is at least 3 minutes. Otherwise it asks for the whole
  configuration (no `known_version`), so the lease is renewed well before it ends whatever the daemon does.
- On failure it keeps the cached config until `lease_expires`. With no config, or after the lease, it
  answers 503 `gate configuration unavailable` (`zeropoint/gate/gate.go:500-503`), and since v0.5.8 it also
  closes every open upgraded connection (WebSocket) when the lease ends (§7).

---

## 4. `GET /zp/authorize` (coordinator web)

Source: `server/web/web.go:906-936`, `server/coord/gate.go:186-231`.

Zeropoint redirects a top-level navigation that has no session to `sign_in_url` with **302**
(`startSignIn`, `zeropoint/gate/session.go:76-89`):

```
<sign_in_url>?host=<route host>&return=<request URI>&state=<state>
```

- The query is `url.Values.Encode()`, so the keys are sorted.
- `state` is 24 random bytes, base64url without padding (32 chars). It is also set as cookie `__Host-zp_state`
  (Secure, HttpOnly, SameSite=None, Max-Age 600, Path /). **Changed in v0.5.11:** the cookie's value is
  `<state>.<mac>`, where `mac` is base64url (no padding) of HMAC-SHA256 under the gate's per-process key over
  `"zp-state\x00" ‖ <route host> ‖ "\x00" ‖ <state>` (`zeropoint/gate/session.go:90-103`); the query's `state`
  is the bare value. Up to v0.5.10 the cookie held the bare state. The coordinator never sees the cookie.
- Only GET requests with `Sec-Fetch-Mode: navigate`, or with an `Accept` header containing `text/html`, are
  redirected. Other requests get 401 `sign-in required`.

**Query parameters:**

| Param | Meaning |
|---|---|
| `host` | the route's full public name. It MUST equal `<label>.<gate_domain>` of an active route exactly (case-sensitive). |
| `state` | nonce. Required, 1–128 bytes. It becomes the assertion `nonce`. |
| `return` | path to return to on the route. If it does not start with `/`, starts with `//`, or contains a control byte (`< 0x20`, `0x7f`) or `\`, it is replaced by `/` (`plainPath`, `server/web/web.go:226-236`). |

**Coordinator behavior:**

1. **No web session:** 303 to `/?next=` + url.QueryEscape(request URI). `/zp/authorize` is one of the pages
   sign-in may return to (`server/web/web.go:205-224`); see `02`.
2. **Route check:** look up an active route with `RouteHost(r) == host` and `now < review_at`, where
   `RouteHost(r) = r.host + "." + gate_domain` (exact byte compare; route `host` labels are unique in the store,
   `server/db/db.go:533-535`). The user ID must be in `allowed_users`, or in the members of a
   group whose ID is in `allowed_groups`. The `return` parameter is normalized (rule in the table above) before
   these checks; the order of the error checks is: rate limit (item 3), route key, `state`, route
   lookup/`public`, membership (`server/web/web.go:917-928`, `server/coord/gate.go:188-219`).
3. **Rate limit** (**new in v0.5.8**): every request that reaches this point takes a token from the signed-in
   user's limit for read requests, a bucket of 60 refilled with one a second and shared with the other pages
   and API reads of that user (`limitUser(s.asks, …)`, `server/web/web.go:920-923`, `server/web/web.go:83-84`;
   see `02`), because each success is a signature. Without a token the answer is the HTML error page with
   **429**, title `Slow down` and the text `too many requests; wait a moment and try again`
   (`server/web/web.go:87`); no assertion is signed.
4. **Errors:** rendered as the HTML error page with **403** and these texts:
   - `routes are not set up` (no route key),
   - `missing state` (empty or > 128 bytes),
   - `no such protected route` (not found, inactive, past review, or `access == public`),
   - `you are not allowed to use this route`.
5. **Success:** 200, with an HTML page whose CSP is:

   ```
   default-src 'none'; script-src 'self'; style-src 'self'; form-action https://<host>; frame-ancestors 'none'; base-uri 'none'
   ```

   and (**new in v0.5.11**) `Referrer-Policy: origin` in place of the site-wide `no-referrer`
   (`server/web/web.go:931-934`), so the browser's POST carries `Origin: https://<control_host>` (and a Referer
   of the origin alone) instead of `Origin: null`. A coordinator that sends `callback_origin` MUST serve this
   page so that browsers send that origin.

   The page contains:

   ```html
   <form id="zp-post" method="post" action="https://<host>/_zp/callback">
     <input type="hidden" name="assertion" value="<token>">
     <input type="hidden" name="state" value="<state>">
     <input type="hidden" name="return" value="<return>">
   </form>
   ```

   The page's script submits the form on `DOMContentLoaded`. A `<noscript>` Continue button is the fallback
   (`server/web/templates/zp_post.html`, `server/web/static/zp.js`). Since v0.5.8 the page links the script
   and style sheet under names that carry a hash of their content, `/static/zp.<12 hex>.js` and
   `/static/app.<12 hex>.css` (`server/web/static.go:17-69`; see `02`); the plain names are still served. The assertion is **never** placed in a URL.
   The browser posts it as `application/x-www-form-urlencoded`.

Note: the coordinator also signs assertions for `access == mesh` routes; it rejects only `public`. Zeropoint v0.5.12
answers `mesh` routes with 403 before any redirect, so in practice this is unreachable.

---

## 5. Assertion (normative)

Source: `core/api/api.go:760-817`, `server/coord/gate.go:220-230`.

### 5.1 Payload

`Assertion` is JSON. The field order below is as Go marshals it.

| JSON | Type | Value set by coordinator |
|---|---|---|
| `aud` | string | the route host (`host` param) |
| `sub` | string | user ID |
| `name` | string | username. Zeropoint forwards it upstream as `Zeropoint-User`. |
| `nonce` | string | the `state` param |
| `jti` | string | 18 random bytes, base64url without padding (24 chars) |
| `iat` | time | now (UTC, RFC 3339 with nanoseconds) |
| `exp` | time | `iat + 60 s` (`MaxAssertionLifetime`) |
| `auth` | string | session auth class: `classical` or `pq` |
| `session_max` | time | `min(now + 15 min, classical cutoff if auth == classical)` |

### 5.2 Token encoding and signature

```
token = base64url_nopad(payload) "." base64url_nopad(sig)
sig   = Ed25519(route_key, "subspace-zeropoint-assertion-v1\x00" || payload)
```

- The context prefix is 32 bytes: the 31 ASCII bytes `subspace-zeropoint-assertion-v1` followed by one NUL byte.
- The signature covers the payload bytes exactly as transmitted.
- The route key is the coordinator's single, global `route-assert` Ed25519 key. Its public half is `assertion_key`
  in `GateConfig`.

### 5.3 Verification

`VerifyAssertion(key, token, aud, now)` (`core/api/api.go:789-813`). Any verifier MUST apply all of these:

1. Split at the first `.`. Base64url-decode both parts (raw, no padding).
2. Verify Ed25519 over the context plus the payload. The key MUST be 32 bytes.
3. JSON-decode. Unknown fields are ignored.
4. Require `aud == expected route host`.
5. Require all of:
   - `exp − iat ≤ 60 s`,
   - `now < exp`,
   - `now ≥ iat − 1 min` (one minute of clock-skew allowance).
6. Require non-empty `jti`, `nonce` and `sub`.

### 5.4 Zeropoint callback

The callback is `POST /_zp/callback`, on `user` routes only (`zeropoint/gate/gate.go:550-554`,
`zeropoint/gate/session.go:146-217`). Zeropoint reaches it only after the checks every request on the route gets
(§7: Host, lease, route rules readable, jail, rate and requests in flight, geo, canonical path); the path and
method allowlists and the cross-origin check (§7 step 10) do not apply to it: the form is posted by the
coordinator's page, which is another origin. Zeropoint processes it as follows:

1. The request body is limited to 16 KiB and parsed as a form.
2. (**New in v0.5.11**) The `Origin` header MUST come from the coordinator's sign-in page
   (`callbackFromCoordinator`, `zeropoint/gate/session.go:105-122`): with `callback_origin` set it MUST equal
   that origin (case-insensitive, a trailing `/` of `callback_origin` ignored), and nothing else is accepted, an
   absent `Origin` included; with no `callback_origin` (an older coordinator, whose page sends `Origin: null`)
   `null`, no `Origin`, or the scheme and host of `sign_in_url` pass. Otherwise 403 `sign-in must come from the
   coordinator's page`. A page of any other origin (another route's included) can no longer post an assertion
   it obtained to a route's callback.
3. The `state` form field MUST be non-empty, and one `__Host-zp_state` cookie MUST equal
   `<state>.<mac>` for this route (§4; constant-time compare). **Changed in v0.5.8:** every cookie the request
   carries under that name is tried and one match is enough, so a cookie planted under the same name can't hide
   the real one; the session cookie is read the same way (`zeropoint/gate/session.go:43-68`,
   `zeropoint/gate/session.go:166-178`). **Changed in v0.5.11:** a cookie planted from elsewhere in the
   registrable domain (a nameless cookie older browsers send back under this name, or one set by another route)
   carries no MAC that verifies for this gate and route.
4. `VerifyAssertion(cfg.assertion_key, assertion, route.host, now)` must pass, and `nonce` must equal the
   `state` field.
5. `jti` must not be in the in-memory replay cache. Entries are kept until `exp + 1 min`.
6. Zeropoint then sets a session cookie:
   - name `__Host-zp_session`, value HMAC-SHA256 with a per-process random key,
   - Secure, HttpOnly, SameSite=Lax, Path /,
   - expiry `min(session_max, now + 15 min)`, or `now + 15 min` if `session_max` is zero.
7. It clears the state cookie (`Max-Age=-1`) and redirects with 303 to the `return` form field if it is a safe
   same-origin path, else to `/` (`safeReturn`, `zeropoint/gate/session.go:125-140`). Safe means all of: it starts
   with `/` but not `//`; it contains no `\` and no control byte (`< 0x20`, `0x7f`), neither raw nor after
   percent-decoding; its percent-decoded form does not start with `//`; and it parses as a URL with no scheme,
   host, user info or opaque part. This is stricter than the coordinator's normalization (§4), which does not
   look at percent-encoded bytes.

Since v0.5.8 zeropoint logs each session it creates (`session created`: user name and ID, route, client
address, `auth`, expiry; no assertion, cookie or state value).

Errors:

| Status | Text | When |
|---|---|---|
| 405 | `method not allowed` | method other than POST |
| 400 | `bad request` | form parse failed |
| 403 | `sign-in must come from the coordinator's page` | `Origin` is not the coordinator's (step 2; **new in v0.5.11**) |
| 403 | `sign-in state mismatch; start again` | no state cookie, empty `state` field, or no cookie carries the field's value with a valid MAC for this route |
| 403 | `sign-in failed` | assertion rejected |
| 403 | `sign-in failed (replayed)` | `jti` already used |

---

## 6. Constants

| Name | Value | Source |
|---|---|---|
| `GateLease` | 10 min | `server/coord/gate.go:26` |
| Lease age at which a poll is answered with a new lease | `GateLease / 2` = 5 min before `lease_expires` (v0.5.8) | `server/coord/gate.go:108` |
| Coordinator long-poll hold | 55 s (`api.DefaultLongPoll`) (v0.5.8) | `core/api/api.go:48`, `server/coord/gate.go:94` |
| Gate endpoint rate limit | 20, then one per 5 s, per node (v0.5.7) | `server/coord/limits.go:71` |
| Request body deadline / size (coordinator) | 15 s / 1 MiB (v0.5.8) | `server/coord/nodeapi.go:61`, `core/api/api.go:47` |
| `RouteSessionTTL` | 15 min | `server/coord/gate.go:29` |
| `MaxAssertionLifetime` | 60 s | `core/api/api.go:779` |
| Assertion context | `"subspace-zeropoint-assertion-v1\x00"` | `core/api/api.go:776` |
| `state` max length (coordinator) | 128 bytes | `server/coord/gate.go:193` |
| `/zp/authorize` per-user limit | 60, then one per second (shared with other reads) (v0.5.8) | `server/web/web.go:83-84` |
| Daemon fetch / poll / socket-call time | 20 s / 75 s / 85 s (v0.5.8) | `client/daemon/gate.go:16-23` |
| Daemon callers waiting for a change | 4 (v0.5.8) | `client/daemon/gate.go:27` |
| Daemon gate-socket connections at once | 8 (v0.5.8) | `client/daemon/socket.go:184` |
| Zeropoint socket-call deadline | 30 s; 100 s when it names a version (v0.5.8) | `zeropoint/cmd/zeropoint/main.go:81-84` |
| Zeropoint refresh | at most one call per 30 s on average, two saved up | `zeropoint/cmd/zeropoint/main.go:188`, `zeropoint/gate/gate.go:339-365` |
| Lease left when zeropoint stops naming its version | half of the lease; never names it if that half is under 3 min (v0.5.8) | `zeropoint/gate/gate.go:170-197` |
| Zeropoint default socket | `/var/run/subspace-gate.sock` (v0.2.1: `/var/run/subspace.sock`) | `zeropoint/cmd/zeropoint/main.go:44` |
| Daemon default gate socket / group | `/var/run/subspace-gate.sock` / `zeropoint` | `client/daemon/daemon.go:79-82` |

## 7. Zeropoint request handling (informative)

Source: `zeropoint/gate/gate.go:399-631`, `zeropoint/gate/limits.go`, `zeropoint/gate/exchange.go`,
`zeropoint/gate/headers.go`, `zeropoint/gate/session.go`, `zeropoint/gate/proxy.go`,
`zeropoint/gate/upgrades.go`, `zeropoint/gate/compress.go`.

**Order of checks** for every HTTPS request (`ServeHTTP`, `zeropoint/gate/gate.go:475-592`); HSTS
(`max-age=63072000`) is always sent:

1. **Host**: lowercased; it may carry a port only if it equals the HTTPS listener's port (from `--listen`,
   default 443); the name must be 1–253 bytes of `[a-z0-9.-]`. Anything else is 400 `bad host`.
   **New in v0.5.11:** when the TLS connection carried a server name (SNI) and it is not the Host name
   (case-insensitive, trailing dots ignored), 421 `misdirected request` (`zeropoint/gate/gate.go:486-495`): one
   route's certificate no longer carries requests for another. A browser that reused a connection across names
   (a wildcard certificate) retries on a new connection, as HTTP/2 prescribes for 421. A connection without SNI is
   served by `Host` alone, as before.
2. No config, or past `lease_expires`: 503 `gate configuration unavailable`.
3. Unknown host: the apex `gate_domain` returns `zeropoint\n`; any other host is 404. A route whose `host` is
   not one lowercase label directly under a valid `gate_domain` is unknown here (**new in v0.5.8**, §2.2).
4. **New in v0.5.8:** a route whose `rate` or `jail` can't be parsed: 503 `route misconfigured`.
5. Jail (403 `forbidden`), then the client's rate and its requests in flight on the route (429
   `too many requests`, and a strike of the rate kind).
6. `geo` or `deny_anonymizers` set: 403 `route rule data unavailable` (no data in v0.5.12).
7. **Canonical path**: the request URL must have no `RawPath` and no opaque part; the path must start with `/`,
   be valid UTF-8 once decoded (**new in v0.5.8**), contain none of the refused characters and equal its
   `path.Clean` form (a trailing `/` allowed). Otherwise 400 `bad request` and a strike. Refused are `;`, `\`,
   `%`, control characters (below U+0020, U+007F–U+009F, U+2028, U+2029) and, **new in v0.5.8**, the
   characters that Unicode normalization or a legacy code page turns into `.`, `/`, `\`, `%` or `;`: U+2024,
   U+2025, U+FE30, U+FE52, U+FF0E, U+2044, U+2215, U+29F8, U+FF0F, U+2216, U+29F5, U+29F9, U+FE68, U+FF3C,
   U+FE6A, U+FF05, U+FE54, U+FF1B (`zeropoint/gate/gate.go:432-473`). Other non-ASCII text passes.
8. `POST /_zp/callback` on a `user` route: §5.4.
9. Path prefix or method not allowed: a strike, then 404 `not found`.
10. **Cross-origin** (**new in v0.5.8**, `zeropoint/gate/gate.go:560-567`, `zeropoint/gate/headers.go:199-238`):
    on a route that is not `public` and has no `cross_origin`, a request with a method other than GET, HEAD
    or OPTIONS, or any request that asks for a WebSocket (`Upgrade` lists `websocket`), is refused with 403
    `cross-origin request refused` unless `Sec-Fetch-Site` is `same-origin` or `none`, or `Sec-Fetch-Site` is
    absent and `Origin` is absent or equals the route's origin (`https://<host>`, with `:<port>` when the
    listener's port isn't 443; compared in lower case). Not a strike. A request with neither header (not a
    browser's page) passes.
11. Access: `public` passes; `user` needs a session (else §4 redirect or 401); `mesh` and unknown modes get 403
    `this route's access mode is not available`.
12. **Body limit** (**changed in v0.5.8**): a `Content-Length` above `body_limit` is 413
    `request body too large` and a strike, before the upstream hears of the request. A body without a declared
    length is cut at the limit while it is forwarded, with the same answer and strike
    (`zeropoint/gate/gate.go:581-589`, `zeropoint/gate/proxy.go:166-173`).

A request whose `Sec-Fetch-Site` is `cross-site` or `same-site` (sent by another page, another route's
included) is refused like any other but never counts as a strike (**new in v0.5.8**,
`zeropoint/gate/gate.go:517-528`).

**Clients, rate and jail** (`zeropoint/gate/limits.go:18-319`):

- Limits are kept per route (by route ID) and client, never across routes (**changed in v0.5.8**).
- A client is the IPv4 address, or the IPv6 `/64` (IPv4-mapped addresses are unmapped). **New in v0.5.8:** an
  IPv6 client is also counted as its `/56` and its `/48`, with 4 and 16 times each allowance (rate, burst,
  requests in flight, strikes); a refusal or jail at any of the three applies.
- Default rate is 20/s with burst 40; a route's `N/unit` gives rate `N/unit` with burst `max(N, 1)`.
- **New in v0.5.8:** one client may have `max(2 × burst, 16)` requests in flight on a route; more get 429.
- Default jail is 30 strikes in 10 min, which jails the client key for 10 min; a route's `N/d` jails after `N`
  strikes within `d` (a sliding window), for `d`. **New in v0.5.8:** refusals for rate or requests in flight
  count as at most one strike per window.
- The rate, strike and jail tables each keep at most 100,000 keys, evicting the least recently used.

**Stalled requests** (**new in v0.5.8**, `zeropoint/gate/exchange.go:19-35`): each read of a request body and
each write of a response has 60 s (`ReadIdle`, `WriteIdle`). A body that stalls gets 408 `request timeout`
(`zeropoint/gate/proxy.go:174-176`); a client that stops reading is cut off. There is no limit on the whole
exchange.

**Proxying:**

- The upstream request's `Host` is always the route host (`<label>.<gate_domain>`), never the client's
  spelling (`zeropoint/gate/proxy.go:151-153`).
- Zeropoint strips client headers named `Forwarded`, `X-Real-IP`, `X-Forwarded-*`, `Zeropoint-*` and every
  header whose name contains `_`. **New in v0.5.8** it also strips `Forwarded-For`, `X-Forwarded`,
  `X-Client-IP`, `Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, `X-Cluster-Client-IP`, `Fastly-Client-IP`,
  `X-Originating-IP`, `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL` and
  `X-Rewrite-URL` (`zeropoint/gate/headers.go:11-65`). **New in v0.5.11:** also the headers an authenticating
  proxy uses to name the user (so an upstream configured to trust one can't be told the user by the client):
  `Remote-User`, `X-Remote-User`, `X-WebAuth-User`, `X-Auth-User`, `X-User`, `X-Username`, `X-Email`,
  `X-User-Email`, `X-Authenticated-User`, `X-Authenticated-Userid`, `X-Authenticated-Groups`,
  `X-Credential-Identifier`, `X-Userinfo`, `X-Id-Token`, `X-Access-Token`, `X-Preferred-Username`,
  `X-Goog-IAP-JWT-Assertion`, `X-MS-Token-AAD-Id-Token`, `X-MS-Token-AAD-Access-Token`, `X-Client-Cert`,
  `X-Client-Verify`, `X-Client-DN`, `X-ARR-ClientCert`, and every header whose name starts with `Remote-`,
  `X-Remote-`, `X-WebAuth-`, `X-Auth-Request-`, `X-Authentik-`, `X-Pomerium-`, `X-Goog-Authenticated-User-`,
  `X-MS-Client-Principal`, `X-Amzn-OIDC-`, `CF-Access-`, `X-Consumer-`, `X-SSL-Client`, `SSL-Client` or
  `X-Client-Cert-` (case-insensitive). Zeropoint names the user only in `Zeropoint-User`.
- **Cookies** (**changed in v0.5.8**, `zeropoint/gate/headers.go:67-120`): the `Cookie` header is forwarded
  byte for byte except for cookies in zeropoint's namespace, which are cut out: a name that starts with
  `__Host-zp_` in any case, or a nameless cookie whose value starts so. Until v0.5.7 the header was parsed and
  rewritten, which dropped values with quotes, spaces or non-ASCII bytes.
- **Upgrades** (**changed in v0.5.6**, `zeropoint/gate/headers.go:122-147`): only a request whose single
  `Upgrade` header is `websocket` is forwarded as an upgrade. Any other loses `Upgrade`, `HTTP2-Settings` and
  the matching `Connection` tokens and is forwarded as a plain request.
- **Upgraded connections end with what admitted them** (**new in v0.5.8**, `zeropoint/gate/upgrades.go:13-119`,
  `zeropoint/gate/exchange.go:135-153`): an open WebSocket is closed when the visitor's session expires, when
  the configuration's lease ends, and when a refresh removes its route or changes its ID, host, `access`,
  `cross_origin`, `paths`, `methods`, `geo`, `deny_anonymizers` or upstream (target, scheme, `target_fqdn`,
  and for https the mesh root or revoked serials), or makes it unreadable. A change of `rate`, `jail`,
  `body_limit` or `review_at` alone doesn't close it. Ordinary requests in progress are not cut short.
- It sets, from the accepted TCP connection and the route only: `Forwarded: for=<ip>;proto=https;host=<host>`
  (IPv6 written as `"[ip]"`), `X-Forwarded-For: <ip>`, `X-Forwarded-Host: <host>`, `X-Forwarded-Proto: https`,
  `Zeropoint-Client-IP: <ip>`, and `Zeropoint-User: <username>` for `user` routes
  (`zeropoint/gate/headers.go:149-166`, `zeropoint/gate/proxy.go:151-159`). These are set after the proxy's own
  hop-by-hop processing, so a client can't remove them with `Connection`.
- Upstream `Set-Cookie` headers lose any `Domain` attribute (host-only cookies), and upstream cookies in
  zeropoint's namespace (as above, nameless ones included since v0.5.8) are dropped
  (`zeropoint/gate/headers.go:168-197`).
- **New in v0.5.8:** of an upstream's `Clear-Site-Data` only the directives `"cache"`, `"storage"`,
  `"executionContexts"`, `"clientHints"`, `"prefetchCache"` and `"prerenderCache"` are passed on (`"cookies"`
  and `"*"` would clear every route's cookies); informational (1xx) responses lose `Set-Cookie` and
  `Clear-Site-Data` (`zeropoint/gate/headers.go:240-270`, `zeropoint/gate/exchange.go:103-118`).
- **Compression** (**new in v0.5.8**, `zeropoint/gate/compress.go:15-95`): on a `public` route with `compress`,
  a final response with a status other than 204, 205, 206 and 304, no `Content-Encoding`, no `Content-Range`, no
  `Cache-Control: no-transform`, a known length of at least 1024 bytes or an unknown length, and a type of
  `text/*` (except `text/event-stream`), `application/json`, `application/javascript`, `application/xml`,
  `*+json` or `*+xml` gets `Vary: Accept-Encoding`, and is gzip-encoded for a client whose `Accept-Encoding`
  allows gzip. Then `Content-Length`, `Accept-Ranges` and digest headers are removed and a strong `ETag`
  becomes a weak one. Never on `user` or `mesh` routes.
- Upstream transport: 5 s dial timeout, 10 s TLS handshake timeout, 60 s response-header timeout, TLS ≥ 1.2;
  kept across refreshes (§3).

**Errors and TLS:**

- An upstream failure gives 502 `upstream unavailable`.
- TLS: ACME TLS-ALPN-01 per route host and for `gate_domain`, or a static certificate via `--tls-cert/--tls-key`.
  **Changed in v0.5.8:** the names with a certificate follow the route table (a served route's name is
  requested when it appears and no longer renewed once it is gone), all names share one ACME account, and a
  ClientHello whose server name is not a host name is refused before any lookup
  (`zeropoint/cmd/zeropoint/main.go:212-225`, `zeropoint/cmd/zeropoint/main.go:281-354`).
- HTTPS listener: TLS ≥ 1.2, `h2` and `http/1.1`, 10 s header timeout, 2 min idle timeout
  (`zeropoint/cmd/zeropoint/main.go:205`, `zeropoint/cmd/zeropoint/main.go:236-237`).
- **Connection caps (new in v0.5.11;** `zeropoint/gate/conns.go`, `zeropoint/cmd/zeropoint/main.go:189-191,232-260`): the
  HTTPS listener holds at most `--max-conns` connections (default 4096), at most `--max-conns-per-ip` (64) per
  client (IPv4 address or IPv6 /64) and `--max-conns-per-site` (256) per IPv4 /24 or IPv6 /48; the port 80
  listener a quarter of `--max-conns` with the same per-client and per-site caps. The caps are applied before
  the TLS handshake. A connection over a client's or a site's cap is closed on arrival. When the listener is
  full, the longest-idle connection (no request yet, or between requests) of the client holding the most is
  closed to make room, else the longest-idle of anyone; only when none is idle is the new one closed. Clients
  behind one address (a NAT) share its 64.
- Port 80 (`--http-listen`, default `:80`): it redirects (301) to `https://<host><URI>` only for a valid Host
  (as in step 1) that is a route host or `gate_domain` and a canonical path (step 7); otherwise 400 or 404. It
  has a 5 s header timeout, 10 s read and write timeouts, 30 s idle timeout and a 16 KiB header limit
  (`zeropoint/cmd/zeropoint/main.go:243-258`, `zeropoint/gate/gate.go:594-613`).

**Command line:** `zeropoint serve [--socket PATH] [--listen :443] [--http-listen :80] [--data /var/lib/zeropoint]
[--acme-directory URL] [--tls-cert FILE --tls-key FILE] [--refresh 30s] [--max-conns 4096] [--max-conns-per-ip 64]
[--max-conns-per-site 256]` (the last three new in v0.5.11), `zeropoint routes [--socket PATH]`,
`zeropoint version` (`zeropoint/cmd/zeropoint/main.go:46-192`). Since v0.5.8 `--refresh` is how often routes
are fetched **at most** (§3, Refresh), and `zeropoint routes` prints, after the table, one line
`not served: "<host>": <reason>` for every route this version won't serve
(`zeropoint/cmd/zeropoint/main.go:157-177`, `zeropoint/gate/gate.go:265-296`).

## 8. Docs vs. code

- spec §3e `mesh` access: in v0.5.12, zeropoint fails `mesh` routes closed with 403. There is no local-daemon
  device assertion, and the client daemon has no loopback assertion endpoint.
- spec §3e "persisted `jti` replay cache": v0.5.12's cache is in memory only. Sessions are also lost on restart,
  because the HMAC key is per process.
- spec §3e "coordinator down: … `user` routes keep existing sessions until their TTL": v0.5.12 refuses everything,
  existing sessions included, once `lease_expires` passes (10 min after the last configuration it received), and
  closes open WebSockets then.
- spec §3e "talks to the coordinator over mTLS with its host's node identity cert": v0.5.12 zeropoint never
  connects to the coordinator. It goes through the daemon's gate socket (§3).
- spec §5 lists `zeropoint status`, `zeropoint jail list|release <ip>` and `zeropoint data status`. v0.5.12 has only
  `serve`, `routes` and `version` (§7).
- docs/spec.md and the code agree on the v0.5.12 sign-in changes (`callback_origin`, the bound state cookie, 421,
  connection caps).

## 9. Mixed-version interop

**The long-poll (v0.5.8) is negotiated by what each side sends; every combination works:**

| zeropoint | daemon | coordinator | What happens |
|---|---|---|---|
| ≥ v0.5.8 | ≥ v0.5.8 | ≥ v0.5.8 | zeropoint names its version; the daemon long-polls; a route change arrives when it is made, an idle gate costs about one request a minute |
| ≥ v0.5.8 | ≥ v0.5.8 | ≤ v0.5.7 | the coordinator ignores the request body and answers every poll at once with 200; the daemon returns that configuration; zeropoint's pacing makes it one fetch per 30 s, as before. `version` is the map version and changes with any change of the mesh |
| ≥ v0.5.8 | ≤ v0.5.7 | any | the daemon ignores `known_version`, sends an empty request and answers at once; one fetch per 30 s |
| ≤ v0.5.7 | ≥ v0.5.8 | any | zeropoint sends no `known_version`; the daemon fetches at once every time; one fetch per 30 s. The old zeropoint uses `version` only for display |

- **Rate limit:** a coordinator from v0.5.7 on limits the endpoint to 20 requests and one more every 5 s per
  node. A gate that fetches every 30 s stays within it; a replacement that fetches more often than once per
  5 s for long is refused with 429.
- **Unreadable rules:** a coordinator before v0.5.8 may send a `rate`, `jail` or `host` that a v0.5.8 or later
  zeropoint refuses to serve (503, or no route at all), where an older zeropoint fell back to a default.
  `zeropoint routes` shows them. A v0.5.8 or later coordinator leaves such routes out, so an older zeropoint
  behind it no longer serves them with a weakened rule.
- **`cross_origin`:** a zeropoint before v0.5.8 ignores the field and applies no cross-origin check at all.
  A v0.5.8 or later zeropoint behind an older coordinator never receives the field, so it refuses cross-origin
  writes and WebSockets on every `user` route, and the route can't opt out until the coordinator is upgraded.
- **`compress`:** ignored by a zeropoint before v0.5.8; never set by a coordinator before v0.5.8.
- **v0.5.12 zeropoint with a v0.2.x daemon:** the v0.2.x daemon has no gate socket, so zeropoint fails with
  `subspace daemon socket /var/run/subspace-gate.sock: … (is zeropoint's user in the zeropoint group?)` until it is
  started with `--socket /var/run/subspace.sock` (and its user is in the `subspace` group).
- **v0.2.x zeropoint with a v0.5.12 daemon:** it keeps using `/var/run/subspace.sock`; the v0.5.12 daemon still
  answers `gate` there for any caller that can connect, so it works as long as its user stays in the `subspace`
  group.
- **Sign-in callback origin (v0.5.11):** every combination signs in. A v0.5.12 coordinator's page sends its real
  origin, which an older zeropoint does not look at; a v0.5.12 zeropoint behind an older coordinator gets no
  `callback_origin` and accepts `null`, no `Origin` or the origin of `sign_in_url`, which is what the older page
  sends. A replacement coordinator that sends `callback_origin` MUST make its sign-in page send exactly that
  origin (a `Referrer-Policy` that keeps the origin), or every sign-in at a v0.5.12 zeropoint fails with 403.
- **State cookie (v0.5.11):** a sign-in started before a zeropoint restart or upgrade fails with `sign-in state
  mismatch` (the key is per process, as for sessions); starting again works.
- **421 (v0.5.11):** a client that sends requests for several route names over one connection (HTTP/2
  connection reuse under a wildcard certificate) gets 421 for the names other than the SNI one; browsers retry on
  a new connection. Non-browser clients that don't must open one connection per name.
- **Revocation:** a coordinator that sends no `revoked_serials` (v0.2.x) gives zeropoint nothing to refuse; a
  v0.2.x zeropoint ignores the field.
- **Host header:** a v0.5.12 zeropoint refuses (400) requests whose `Host` carries a port other than its listener's,
  and always sends the route host upstream; upstreams that relied on seeing another `Host` (e.g. with a port) see
  the plain route name.
- **Return paths:** a v0.5.12 coordinator normalizes `return` values with `\` or control bytes to `/`; a v0.2.x
  coordinator passes them through and a v0.5.12 zeropoint then redirects to `/` (§5.4). Either way the user lands
  on a same-origin path.

## 10. Open questions

- `GateRoute.extra` is defined but never populated. Its intended keys are unknown.
- (Resolved) Route host matching in `/zp/authorize` is case-sensitive, while zeropoint lowercases incoming `Host`.
  This cannot disagree in v0.5.12: route labels pass `validate.Label` (lowercase letters, digits, inner hyphens
  only, `core/model/model.go:643`, `core/validate/validate.go:45-63`) and `gate_domain` passes `validate.Domain`
  (every label lowercase, `core/validate/validate.go:84-101`). A coordinator MUST keep both lowercase.
