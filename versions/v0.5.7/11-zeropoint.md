<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 11. zeropoint contracts: gate config, assertions, `/zp/authorize`, daemon `gate` call

Release: **v0.5.7** (snapshot `a622154`). Citations are `path:LINE` relative to the snapshot root.

`zeropoint` is the inbound gate. It is a fourth binary that runs next to a `subspace` daemon enrolled in a **gate
tranche**. This document specifies only what the **coordinator** and the **client** must provide so that the
real v0.5.7 zeropoint works. Zeropoint's own behavior is described where it constrains the other two (marked
informative where it does not).

**v0.5.7 changes no zeropoint code:** the `zeropoint/` tree at `a622154` is the one of v0.5.6 (`8f16cec`), and so
are the gate config, the assertion, `/zp/authorize` and the daemon's `gate` socket call. One thing changes around
it, on the coordinator: `POST /api/v1/node/gate` is now rate limited per node and can be answered **429** (§2,
§3). *(Informative.)* Upstream's gate host kept its v0.5.6 zeropoint binary when the release was rolled out on
2026-11-25; only the `subspace` daemon next to it was updated to v0.5.7.

Related documents:

- Routes as policy objects, and how the target's packet filter admits the gate node on routed ports:
  `04-netmap-and-policy.md`.
- The route-assertion key, the mesh root and revoked certificate serials: `01-pki.md`, `04-netmap-and-policy.md`.
- Web sessions and sign-in (`/?next=`): `02-enrollment-and-web.md`.
- Daemon socket framing and authorization: `12-local-interfaces.md`.

---

## 1. Data flow overview (informative)

```
zeropoint ──unix socket {"cmd":"gate"}──▶ subspace daemon ──mTLS POST /api/v1/node/gate──▶ hyperspace
          (/var/run/subspace-gate.sock)
browser ──▶ zeropoint (route, no session) ──302──▶ https://<control_host>/zp/authorize?host&return&state
        ──(sign-in)──▶ auto-POST form ──▶ https://<route host>/_zp/callback ──303──▶ <return>
zeropoint ──plain TCP (http) or TLS (https) via the mesh (WireGuard)──▶ <target mesh IP>:<port>
```

---

## 2. `POST /api/v1/node/gate`

Source: `server/coord/gate.go:46-101`, `server/coord/nodeapi.go:45`.

- **Method:** `POST`. There is no GET handler, and a GET returns 405 from the Go mux.
  Note: the path constant is named `PathGateConfig` (`core/api/api.go:463-464`).
- **Authentication:** node mTLS (`nodeAuth`). Request body: ignored. The client sends `{}`. A v0.5.7 daemon
  reaches the coordinator under its mesh TLS name and trusts only the pinned mesh root (03), so the gate
  configuration — and with it `assertion_key` and `mesh_root` — is bound to the mesh root.
- **Rate limit (new in v0.5.7):** per calling node, 20 calls at once, then one more every 5 s (`limitGateConfig`,
  `server/coord/limits.go:34,62`; `server/coord/nodeapi.go:45,161-168`; 03 §3.1). A call past the budget is
  answered **429** with header `Retry-After: <n>` (whole seconds until the next token, rounded up) and
  `{"error":"too many requests; try again in <n>s"}`, before every other check below, so also for a caller that
  would otherwise get 409, 503 or 403. Every call counts, whatever its outcome and whatever the caller's tranche:
  any enrolled node can call the endpoint. The buckets are in memory and start full again after a coordinator
  restart. Up to v0.5.6 the endpoint was not rate limited.
- **Who may fetch:** the caller MUST meet all of these:
  - strict identity (else 409),
  - in a tranche with `gate = true`,
  - `Active` (not quarantined, disabled or key-expired; see `04`).

  Otherwise the coordinator returns 403.

Note: a tranche created with `gate` is always `exposed` (`server/coord/coord.go:184`).

| Status | Body |
|---|---|
| 200 | `GateConfig` |
| 401 | node auth errors |
| 403 | `{"error":"only active nodes in a gate tranche get route configuration"}` |
| 409 | `{"error":"node identity changed; renew first"}` |
| 421 | only with `hyperspace serve -node-api-mesh-only`, for a request not made under the mesh TLS name (03 §2.1) |
| 429 | `{"error":"too many requests; try again in <n>s"}`, with `Retry-After: <n>` (**new in v0.5.7**): the calling node's budget of gate calls is used up |
| 503 | `{"error":"route assertion key not ready"}`: no route-assertion key (`EnsureRouteKey` runs at startup, `server/cmd/hyperspace/main.go:281`) |

Checks run in this order: node authentication (401), since v0.5.7 the rate limit (429), strict identity (409),
route key present (503), gate tranche and `Active` (403) (`server/coord/nodeapi.go:45`,
`server/coord/gate.go:48-99`). *(Informative.)* Since v0.5.7 the handler looks at the caller's tranche before it
builds the policy snapshot, so a caller outside the gate tranches is refused after a lookup of its own node and
tranche; the answer is the same 403 (`server/coord/gate.go:64-73`). `version` is the value of the coordinator's map version
(03 §5.5) when the config is built;
zeropoint uses it only for display (`zeropoint routes`).

### 2.1 `GateConfig` (`core/api/api.go:486-500`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `version` | uint64 | number | coordinator map version (store sequence + dynamic version), informative |
| `issued` | time | RFC 3339 nanoseconds, UTC | when issued |
| `lease_expires` | time | RFC 3339 nanoseconds, UTC | `issued + GateLease` (10 min, `server/coord/gate.go:22`). Zeropoint refuses **everything** after this. |
| `gate_domain` | string | | `gate_domain` deployment variable |
| `sign_in_url` | string | | `https://<control_host>/zp/authorize` |
| `assertion_key` | bytes | standard base64 (32-byte raw Ed25519 public key) | route-assertion public key |
| `mesh_root` | bytes | standard base64 of DER | mesh root CA certificate |
| `routes` | array of GateRoute | never `null`; `[]` when empty | routes this node serves |
| `revoked_serials` | array of string | omitempty (**new in v0.3.0**) | hex serials (lowercase, no leading zeros, Go `big.Int.Text(16)`) of mesh certificates upstreams must not present; the same list as the network map's (`revokedSerials`, `server/coord/netmap.go:312-345`; see 04) |

`revoked_serials` lists, sorted and without duplicates, the node certificate and every unexpired service
certificate of each node that is not `Active`, plus every unexpired certificate retired before its expiry
(issued for an owner or tranche the node no longer has). The coordinator MUST send it; zeropoint MUST treat an
absent list as empty (`api.NewRevokedSet`, which lowercases each entry, `core/api/api.go:502-517`).

### 2.2 `GateRoute` (`core/api/api.go:466-484`)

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
| `methods` | []string | omitempty | method allowlist; absent means GET and HEAD |
| `body_limit` | int64 | omitempty | max request body bytes; absent means unlimited |
| `rate` | string | omitempty | `N/s`, `N/m` or `N/h` |
| `jail` | string | omitempty | `N/<Go duration>` |
| `geo` | string | omitempty | country rule (non-empty means fail closed in v0.5.7) |
| `deny_anonymizers` | bool | omitempty | if true, fail closed in v0.5.7 |
| `review_at` | time | RFC 3339 nanoseconds | review date |
| `extra` | map | omitempty | never set by v0.5.7 |

**Route selection** (`server/coord/gate.go:78-93`). A route is included if all of these hold, in store order
(ascending route ID):

- `status == "active"`,
- `now < review_at`,
- its gate is this node (`gate_node_id == caller`) **or** this node's tranche (`gate_tranche_id == caller.tranche`),
- the target node exists and is `Active`.

Routes whose target is inactive are silently omitted, so they fail closed.

Example:

```json
{"version":1795162008123,"issued":"2026-11-21T09:00:00.123456789Z","lease_expires":"2026-11-21T09:10:00.123456789Z",
 "gate_domain":"gate.example.net","sign_in_url":"https://control.example.net/zp/authorize",
 "assertion_key":"q1b7...32 bytes...=","mesh_root":"MIIB...DER...",
 "routes":[{"id":"r_01","host":"calendar.gate.example.net","target_fqdn":"cal.cloud.mesh.example.net",
   "target_ip":"10.97.0.7","target_port":8443,"upstream_scheme":"https","access":"user",
   "paths":["/"],"review_at":"2027-05-01T00:00:00Z"}],
 "revoked_serials":["1f3a9c0e5d"]}
```

---

## 3. Client daemon `gate` socket call (normative for the client)

The client daemon MUST implement the socket command `gate`, so that zeropoint never holds the node key
(`client/daemon/socket.go:177-178`, `client/daemon/daemon.go:1357-1366`).

**Sockets.** Since v0.3.0 the daemon answers `gate` on two Unix stream sockets (`client/daemon/daemon.go:62-77`,
`client/daemon/daemon.go:120-173`, `client/daemon/socket.go:73-106`):

| Socket | Default path | Daemon flag | Access | Commands |
|---|---|---|---|---|
| gate socket (**new**) | `/var/run/subspace-gate.sock` | `-gate-socket PATH` (empty disables it) | owner root; group `-gate-group` (default `zeropoint`) with mode 0660 if that group exists and the chown succeeds, else mode 0600 | `gate` only; any other `cmd` gets `{"status":{…},"error":"this socket only answers gate"}`. No peer-credential check. |
| CLI socket | `/var/run/subspace.sock` | `-socket PATH` | group `subspace` (Linux) / `admin` (macOS), see 12 §12.2.1 | all commands; `gate` is allowed for every caller that can connect |

- v0.5.7 zeropoint uses the **gate socket** by default (`zeropoint/cmd/zeropoint/main.go:36-39`,
  `zeropoint/cmd/zeropoint/main.go:106`, `zeropoint/cmd/zeropoint/main.go:123`). A replacement client MUST serve
  `gate` on the gate socket at its default path (unless disabled by flag), and MUST keep serving it on the CLI
  socket too, for zeropoint instances started with `--socket /var/run/subspace.sock`.
- If the gate socket cannot be created, the v0.5.7 daemon logs `gate socket unavailable` and runs without it.
- The daemon removes any existing file at each path before listening, so the sockets are recreated on every
  start and after a self re-exec (`reexec`, 12 §12.2.4).

**Exchange.** Zeropoint writes one JSON object, the daemon replies with one JSON object (newline-terminated by
`json.Encoder`), and the connection is then closed. Zeropoint sets a 30 s deadline, and so does the daemon.

**Request**, exactly as zeropoint sends it (`zeropoint/cmd/zeropoint/main.go:84`):

```json
{"cmd":"gate"}
```

**Response.** The daemon's generic `Response` object:

- `status` is always present but, for `gate`, is the Go zero `Status` (the daemon does not fill it for this op;
  12 §12.2.4); zeropoint ignores it.
- On success: `"gate": <GateConfig>`.
- On failure: `"error": "<text>"` and no `gate`.

```json
{"status":{...},"gate":{"version":1795162008123,"issued":"...","lease_expires":"...", ... }}
{"status":{...},"error":"the tunnel is down (subspace up)"}
{"status":{...},"error":"coordinator: only active nodes in a gate tranche get route configuration (HTTP 403)"}
{"status":{...},"error":"coordinator: too many requests; try again in 4s (HTTP 429)"}
```

Zeropoint reads only `gate` and `error` (`zeropoint/cmd/zeropoint/main.go:87-100`):

- a non-empty `error` is a failure,
- an absent or `null` `gate` is a failure (`daemon returned no gate configuration`),
- a connect failure is reported as `subspace daemon socket <path>: <err> (is zeropoint's user in the zeropoint
  group?)`.

**Daemon obligations:**

1. On `gate`, call `POST /api/v1/node/gate` with the node certificate. v0.5.7 uses a 20 s timeout and keeps no
   cache, so every call goes to the coordinator.
2. Return the decoded `GateConfig` unchanged. Every field in §2.1 and §2.2, `revoked_serials` included, must
   survive the round trip.
3. On non-200 responses, return the error text as `coordinator: <error> (HTTP <code>)`
   (`client/control/control.go:90`, `client/control/control.go:229-236`). This includes the 429 a v0.5.7
   coordinator can answer (§2): the daemon passes it on like any other error, does not retry, does not read
   `Retry-After` and has no earlier config to fall back on. Each `gate` socket call is one coordinator call
   and takes one token of the node's budget.
4. With no tunnel session, return `the tunnel is down (subspace up)`.
5. The daemon does **not** itself check that it is in a gate tranche; the coordinator enforces that.

**Other client obligations to zeropoint:**

- Keep the tunnel up and the gate node's map current. Zeropoint reaches targets by dialing
  `target_ip:target_port` with ordinary sockets (5 s dial timeout), so the OS must route mesh addresses through
  the subspace interface.
- On the **target** node, admit the gate node on routed ports (see `04`).
- Give the zeropoint service user access to the gate socket: create the `zeropoint` group (or whatever
  `-gate-group` names) and put the user in it. With v0.5.7 it no longer needs the CLI group `subspace`.
- For `upstream_scheme = https`, the target serves a mesh **service certificate** (see `01`, `03`
  `/api/v1/node/service-cert`). Zeropoint verifies it as follows (`zeropoint/gate/gate.go:161-203`):
  - the chain must verify to `mesh_root` (default `x509.Verify` options: ServerAuth EKU, current time), with the
    other presented certificates as intermediates,
  - **new in v0.3.0:** the leaf's serial MUST NOT be in `revoked_serials` (`upstream certificate is revoked`),
  - one of the leaf's DNS SANs must equal `target_fqdn` or end with `"." + target_fqdn`.

**Refresh (informative):** zeropoint fetches at startup and then every `--refresh` (default 30 s). On failure it
keeps the cached config until `lease_expires`. With no config, or after the lease, it answers 503
`gate configuration unavailable` (`zeropoint/gate/gate.go:97-140`, `zeropoint/gate/gate.go:306-313`).

**Refresh and the rate limit (new with a v0.5.7 coordinator; informative for zeropoint, which did not change).**
`zeropoint serve` fetches once before it listens and once more as its refresh loop starts, then once per
`--refresh`; `zeropoint routes` fetches once per run (`zeropoint/cmd/zeropoint/main.go:108,140-143`,
`zeropoint/gate/gate.go:128-140`). At the default 30 s that is far inside the budget of §2 (20 at once, one
per 5 s); a `--refresh` below 5 s uses tokens faster than they return and, once the first 20 are gone, has
part of its fetches refused. Everything that asks one daemon shares that node's budget: several zeropoint processes,
`zeropoint routes` runs, and any other caller of the `gate` socket command. A refused fetch is a failed
refresh like any other: zeropoint logs `config refresh failed; serving from cache until the lease ends`, keeps
serving from the config it has and tries again at the next interval; it needs one fetch to succeed in every
10 minutes (`GateLease`). A coordinator that limits this call MUST leave a gate node able to fetch a config
well within every `GateLease`, and SHOULD admit the default pattern (two calls at start, then one per 30 s).

---

## 4. `GET /zp/authorize` (coordinator web)

Source: `server/web/web.go:711-733`, `server/coord/gate.go:103-148`.

Zeropoint redirects a top-level navigation that has no session to `sign_in_url` with **302**
(`zeropoint/gate/gate.go:563-576`):

```
<sign_in_url>?host=<route host>&return=<request URI>&state=<state>
```

- The query is `url.Values.Encode()`, so the keys are sorted.
- `state` is 24 random bytes, base64url without padding (32 chars). It is also set as cookie `__Host-zp_state`
  (Secure, HttpOnly, SameSite=None, Max-Age 600, Path /).
- Only GET requests with `Sec-Fetch-Mode: navigate`, or with an `Accept` header containing `text/html`, are
  redirected. Other requests get 401 `sign-in required`.

**Query parameters:**

| Param | Meaning |
|---|---|
| `host` | the route's full public name. It MUST equal `<label>.<gate_domain>` of an active route exactly (case-sensitive). |
| `state` | nonce. Required, 1–128 bytes. It becomes the assertion `nonce`. |
| `return` | path to return to on the route. If it does not start with `/`, starts with `//`, or contains a control byte (`< 0x20`, `0x7f`) or `\`, it is replaced by `/` (`plainPath`, `server/web/web.go:156-166`). |

**Coordinator behavior:**

1. **No web session:** 303 to `/?next=` + url.QueryEscape(request URI). `/zp/authorize` is one of the pages
   sign-in may return to (`server/web/web.go:135-154`); see `02`.
2. **Route check:** look up an active route with `RouteHost(r) == host` and `now < review_at`, where
   `RouteHost(r) = r.host + "." + gate_domain` (exact byte compare; route `host` labels are unique in the store,
   `server/db/db.go:453-455`). The user ID must be in `allowed_users`, or in the members of a
   group whose ID is in `allowed_groups`. The `return` parameter is normalized (rule in the table above) before
   these checks; the order of the error checks is: route key, `state`, route lookup/`public`, membership
   (`server/coord/gate.go:105-136`).
3. **Errors:** rendered as the HTML error page with **403** and these texts:
   - `routes are not set up` (no route key),
   - `missing state` (empty or > 128 bytes),
   - `no such protected route` (not found, inactive, past review, or `access == public`),
   - `you are not allowed to use this route`.
4. **Success:** 200, with an HTML page whose CSP is:

   ```
   default-src 'none'; script-src 'self'; style-src 'self'; form-action https://<host>; frame-ancestors 'none'; base-uri 'none'
   ```

   The page contains:

   ```html
   <form id="zp-post" method="post" action="https://<host>/_zp/callback">
     <input type="hidden" name="assertion" value="<token>">
     <input type="hidden" name="state" value="<state>">
     <input type="hidden" name="return" value="<return>">
   </form>
   ```

   `/static/zp.js` submits the form on `DOMContentLoaded`. A `<noscript>` Continue button is the fallback
   (`server/web/templates/zp_post.html`, `server/web/static/zp.js`). The assertion is **never** placed in a URL.
   The browser posts it as `application/x-www-form-urlencoded`.

Note: the coordinator also signs assertions for `access == mesh` routes; it rejects only `public`. Zeropoint v0.5.7
answers `mesh` routes with 403 before any redirect, so in practice this is unreachable.

---

## 5. Assertion (normative)

Source: `core/api/api.go:519-576`, `server/coord/gate.go:137-147`.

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

`VerifyAssertion(key, token, aud, now)` (`core/api/api.go:548-572`). Any verifier MUST apply all of these:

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

The callback is `POST /_zp/callback`, on `user` routes only (`zeropoint/gate/gate.go:595-644`). Zeropoint reaches
it only after the checks every request on the route gets (§7: Host, lease, jail, rate, geo, canonical path); the
path and method allowlists do not apply to it. Zeropoint processes it as follows:

1. The request body is limited to 16 KiB and parsed as a form.
2. The `state` form field MUST be non-empty and equal the `__Host-zp_state` cookie (constant-time compare).
3. `VerifyAssertion(cfg.assertion_key, assertion, route.host, now)` must pass, and `nonce` must equal the state
   cookie.
4. `jti` must not be in the in-memory replay cache. Entries are kept until `exp + 1 min`.
5. Zeropoint then sets a session cookie:
   - name `__Host-zp_session`, value HMAC-SHA256 with a per-process random key,
   - Secure, HttpOnly, SameSite=Lax, Path /,
   - expiry `min(session_max, now + 15 min)`, or `now + 15 min` if `session_max` is zero.
6. It clears the state cookie (`Max-Age=-1`) and redirects with 303 to the `return` form field if it is a safe
   same-origin path, else to `/` (`safeReturn`, `zeropoint/gate/gate.go:578-593`). Safe means all of: it starts
   with `/` but not `//`; it contains no `\` and no control byte (`< 0x20`, `0x7f`), neither raw nor after
   percent-decoding; its percent-decoded form does not start with `//`; and it parses as a URL with no scheme,
   host, user info or opaque part. This is stricter than the coordinator's normalization (§4), which does not
   look at percent-encoded bytes.

Errors:

| Status | Text | When |
|---|---|---|
| 405 | `method not allowed` | method other than POST |
| 400 | `bad request` | form parse failed |
| 403 | `sign-in state mismatch; start again` | no state cookie, empty `state` field, or field and cookie differ |
| 403 | `sign-in failed` | assertion rejected |
| 403 | `sign-in failed (replayed)` | `jti` already used |

---

## 6. Constants

| Name | Value | Source |
|---|---|---|
| `GateLease` | 10 min | `server/coord/gate.go:22` |
| `RouteSessionTTL` | 15 min | `server/coord/gate.go:25` |
| `MaxAssertionLifetime` | 60 s | `core/api/api.go:538` |
| Assertion context | `"subspace-zeropoint-assertion-v1\x00"` | `core/api/api.go:535` |
| `state` max length (coordinator) | 128 bytes | `server/coord/gate.go:110` |
| Zeropoint refresh | 30 s | `zeropoint/cmd/zeropoint/main.go:130` |
| Gate config rate limit, per node (new in v0.5.7) | 20 at once, then 1 per 5 s | `server/coord/limits.go:62` |
| Zeropoint default socket | `/var/run/subspace-gate.sock` (v0.2.1: `/var/run/subspace.sock`) | `zeropoint/cmd/zeropoint/main.go:39` |
| Daemon default gate socket / group | `/var/run/subspace-gate.sock` / `zeropoint` | `client/daemon/daemon.go:74-77` |

## 7. Zeropoint request handling (informative)

Source: `zeropoint/gate/gate.go:258-516`, `zeropoint/gate/gate.go:697-804`.

**Order of checks** for every HTTPS request (`ServeHTTP`, `zeropoint/gate/gate.go:298-373`); HSTS
(`max-age=63072000`) is always sent:

1. **Host** (**new in v0.3.0**): lowercased; it may carry a port only if it equals the HTTPS listener's port
   (from `--listen`, default 443); the name must be 1–253 bytes of `[a-z0-9.-]`. Anything else is 400 `bad host`.
2. No config, or past `lease_expires`: 503 `gate configuration unavailable`.
3. Unknown host: the apex `gate_domain` returns `zeropoint\n`; any other host is 404.
4. Jail (403 `forbidden`), then the per-(route, client) rate (429 `too many requests`, and a strike).
5. `geo` or `deny_anonymizers` set: 403 `route rule data unavailable` (no data in v0.5.7).
6. **Canonical path** (**new in v0.3.0**): the request URL must have no `RawPath` and no opaque part, the path
   must start with `/`, contain no `;`, `\` or `%` and no control byte after decoding, and equal its `path.Clean`
   form (a trailing `/` allowed). Otherwise 400 `bad request` and a strike.
7. `POST /_zp/callback` on a `user` route: §5.4.
8. Path prefix or method not allowed: a strike, then 404 `not found`.
9. Access: `public` passes; `user` needs a session (else §4 redirect or 401); `mesh` and unknown modes get 403
   `this route's access mode is not available`.

**Clients, rate and jail:**

- The client key is the IPv4 address, or the IPv6 `/64` (**new in v0.3.0**; IPv4-mapped addresses are unmapped).
- Default rate is 20/s with burst 40; a route's `N/unit` gives rate `N/unit` with burst `max(N, 1)`. Default jail
  is 30 strikes in 10 min, which jails the client key for 10 min; a route's `N/d` jails after `N` strikes within
  `d`, for `d`.
- The rate, strike and jail tables each keep at most 100,000 keys, evicting the least recently used
  (**new in v0.3.0**; v0.2.1 wiped a full table).

**Proxying:**

- **Changed in v0.3.0:** the upstream request's `Host` is always the route host (`<label>.<gate_domain>`), never
  the client's spelling (`zeropoint/gate/gate.go:206-214`).
- Zeropoint strips client headers named `Forwarded`, `X-Real-IP`, `X-Forwarded-*`, `Zeropoint-*`, and (**new in
  v0.3.0**) every header whose name contains `_`, plus `__Host-zp_*` cookies (`zeropoint/gate/gate.go:420-439`).
- **Since v0.5.6** (`plainUnlessWebSocket`, `zeropoint/gate/gate.go:438,441-466`; test
  `TestOnlyWebSocketUpgrades`, `zeropoint/gate/gate_test.go:635-663`): only a WebSocket upgrade reaches the
  upstream as an upgrade. A request with no `Upgrade` header, or with exactly one `Upgrade` header line whose
  value is `websocket` (surrounding space trimmed, any letter case), is forwarded as before. Every other
  request that carries `Upgrade` (another protocol such as `h2c` or `TLS/1.3`, a list such as
  `websocket, h2c`, or more than one `Upgrade` line) is forwarded as the plain request it also is: zeropoint
  removes the `Upgrade` and `HTTP2-Settings` headers and the tokens `upgrade` and `http2-settings` (any letter
  case) from `Connection`, keeping the other `Connection` tokens (joined with `, `; no `Connection` header when
  none is left). The request is not refused, and the upstream answers it as an ordinary request. Up to v0.5.5
  zeropoint forwarded any `Upgrade` and, once the upstream answered 101, copied bytes both ways unexamined; by
  upstream's account "An upstream that accepts 'Upgrade: h2c' would then take any request (any path and
  method, no body limit, forged Zeropoint-User and Zeropoint-Client-IP) from a client allowed one path"
  (commit 7da9ac7). This binds neither the client nor the coordinator; a route target sees it as: WebSocket
  works as before, no other protocol switch ever arrives.
- It sets, from the accepted TCP connection and the route only: `Forwarded: for=<ip>;proto=https;host=<host>`
  (IPv6 written as `"[ip]"`), `X-Forwarded-For: <ip>`, `X-Forwarded-Host: <host>`, `X-Forwarded-Proto: https`,
  `Zeropoint-Client-IP: <ip>`, and `Zeropoint-User: <username>` for `user` routes
  (`zeropoint/gate/gate.go:468-484`). These are set after the proxy's own hop-by-hop processing, so a client
  can't remove them with `Connection`.
- **New in v0.3.0:** upstream `Set-Cookie` headers lose any `Domain` attribute (host-only cookies), and upstream
  cookies named `__Host-zp_*` are dropped (`zeropoint/gate/gate.go:486-516`).
- Upstream transport: 5 s dial timeout, 60 s response-header timeout, TLS ≥ 1.2.

**Errors and TLS:**

- An upstream failure gives 502 `upstream unavailable`.
- TLS: ACME TLS-ALPN-01 per route host and for `gate_domain`, or a static certificate via `--tls-cert/--tls-key`.
- Port 80 (`--http-listen`, default `:80`): **changed in v0.3.0**, it redirects (301) to `https://<host><URI>` only
  for a valid Host (as in step 1) that is a route host or `gate_domain` and a canonical path (step 6); otherwise
  400 or 404. It has a 5 s header timeout, 10 s read and write timeouts, 30 s idle timeout and a 16 KiB header
  limit (`zeropoint/cmd/zeropoint/main.go:179-188`, `zeropoint/gate/gate.go:375-394`).

**Command line:** `zeropoint serve [--socket PATH] [--listen :443] [--http-listen :80] [--data /var/lib/zeropoint]
[--acme-directory URL] [--tls-cert FILE --tls-key FILE] [--refresh 30s]`, `zeropoint routes [--socket PATH]`,
`zeropoint version` (`zeropoint/cmd/zeropoint/main.go:41-131`).

## 8. Docs vs. code

- spec §3e `mesh` access: in v0.5.7, zeropoint fails `mesh` routes closed with 403. There is no local-daemon
  device assertion, and the client daemon has no loopback assertion endpoint.
- spec §3e "persisted `jti` replay cache": v0.5.7's cache is in memory only. Sessions are also lost on restart,
  because the HMAC key is per process.
- spec §3e "coordinator down: … `user` routes keep existing sessions until their TTL": v0.5.7 refuses everything,
  existing sessions included, once `lease_expires` passes (10 min after the last successful fetch).
- spec §3e "talks to the coordinator over mTLS with its host's node identity cert": v0.5.7 zeropoint never
  connects to the coordinator. It goes through the daemon's gate socket (§3).
- spec §5 lists `zeropoint status`, `zeropoint jail list|release <ip>` and `zeropoint data status`. v0.5.7 has only
  `serve`, `routes` and `version` (§7).

## 9. Mixed-version interop

- **v0.5.7 zeropoint with a v0.2.x daemon:** the v0.2.x daemon has no gate socket, so zeropoint fails with
  `subspace daemon socket /var/run/subspace-gate.sock: … (is zeropoint's user in the zeropoint group?)` until it is
  started with `--socket /var/run/subspace.sock` (and its user is in the `subspace` group).
- **v0.2.x zeropoint with a v0.5.7 daemon:** it keeps using `/var/run/subspace.sock`; the v0.5.7 daemon still
  answers `gate` there for any caller that can connect, so it works as long as its user stays in the `subspace`
  group.
- **Revocation:** a coordinator that sends no `revoked_serials` (v0.2.x) gives zeropoint nothing to refuse; a
  v0.2.x zeropoint ignores the field.
- **Host header:** a v0.5.7 zeropoint refuses (400) requests whose `Host` carries a port other than its listener's,
  and always sends the route host upstream; upstreams that relied on seeing another `Host` (e.g. with a port) see
  the plain route name.
- **Upgrades (since v0.5.6):** a zeropoint up to v0.5.5 forwards every `Upgrade` request to the route target;
  a v0.5.6 or v0.5.7 one forwards only WebSocket upgrades as upgrades (§7). The gate config, the assertion and
  the `gate` socket call are the same in all of them, so a zeropoint of v0.5.6 or v0.5.7 works with a daemon and
  a coordinator of v0.5.5 and the reverse.
- **v0.5.6 and v0.5.7 (new):** the zeropoint code is the same in both, so a v0.5.6 zeropoint binary next to a
  v0.5.7 daemon, with a v0.5.7 coordinator, is the v0.5.7 arrangement (and what upstream's gate host runs).
  What a zeropoint of any version meets with a v0.5.7 coordinator and not with an older one is the 429 of §2:
  it reaches zeropoint as a failed fetch (§3) and is harmless at the default refresh interval. A v0.5.7 daemon
  with a coordinator up to v0.5.6 never gets it.
- **Return paths:** a v0.5.7 coordinator normalizes `return` values with `\` or control bytes to `/`; a v0.2.x
  coordinator passes them through and a v0.5.7 zeropoint then redirects to `/` (§5.4). Either way the user lands
  on a same-origin path.

## 10. Open questions

- `GateRoute.extra` is defined but never populated. Its intended keys are unknown.
- (Resolved) Route host matching in `/zp/authorize` is case-sensitive, while zeropoint lowercases incoming `Host`.
  This cannot disagree in v0.5.7: route labels pass `validate.Label` (lowercase letters, digits, inner hyphens
  only, `core/model/model.go:555`, `core/validate/validate.go:23-41`) and `gate_domain` passes `validate.Domain`
  (every label lowercase, `core/validate/validate.go:43-60`). A coordinator MUST keep both lowercase.
