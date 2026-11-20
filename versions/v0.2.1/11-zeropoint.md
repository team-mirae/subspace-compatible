<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 11. zeropoint contracts: gate config, assertions, `/zp/authorize`, daemon `gate` call

Release: **v0.2.1** (snapshot `0193685`). Citations are `path:LINE` relative to the snapshot root.

`zeropoint` is the inbound gate. It is a fourth binary that runs next to a `subspace` daemon enrolled in a **gate
tranche**. This document specifies only what the **coordinator** and the **client** must provide so that the
real v0.2.1 zeropoint works. Zeropoint's own behavior is described where it constrains the other two (marked
informative where it does not).

Related documents:

- Routes as policy objects, and how the target's packet filter admits the gate node on routed ports:
  `04-netmap-and-policy.md`.
- The route-assertion key and the mesh root: `01-pki.md`.
- Web sessions and sign-in (`/?next=`): `02-enrollment-and-web.md`.
- Daemon socket framing: `12-local-interfaces.md`.

---

## 1. Data flow overview (informative)

```
zeropoint ──unix socket {"cmd":"gate"}──▶ subspace daemon ──mTLS POST /api/v1/node/gate──▶ hyperspace
browser ──▶ zeropoint (route, no session) ──302──▶ https://<control_host>/zp/authorize?host&state&return
        ──(sign-in)──▶ auto-POST form ──▶ https://<route host>/_zp/callback ──303──▶ <return>
zeropoint ──plain TCP via the mesh (WireGuard)──▶ <target mesh IP>:<port>
```

---

## 2. `POST /api/v1/node/gate`

Source: `server/coord/gate.go:46-96`, `server/coord/nodeapi.go:34`.

- **Method:** `POST`. There is no GET handler, and a GET returns 405 from the Go mux.
  Note: the path constant is named `PathGateConfig` (`core/api/api.go:434-435`).
- **Authentication:** node mTLS (`nodeAuth`). Request body: ignored. The client sends `{}`.
- **Who may fetch:** the caller MUST meet all of these:
  - strict identity (else 409),
  - in a tranche with `gate = true`,
  - `Active` (not quarantined, disabled or key-expired; see `04`).

  Otherwise the coordinator returns 403.

Note: a tranche created with `gate` is always `exposed` (`server/coord/coord.go:163-164`).

| Status | Body |
|---|---|
| 200 | `GateConfig` |
| 401 | node auth errors |
| 403 | `{"error":"only active nodes in a gate tranche get route configuration"}` |
| 409 | `{"error":"node identity changed; renew first"}` |
| 503 | `{"error":"route assertion key not ready"}`: no route-assertion key (`EnsureRouteKey` runs at startup, `server/cmd/hyperspace/main.go:280`) |

Checks run in this order: strict identity (409), route key present (503), gate tranche and `Active` (403)
(`server/coord/gate.go:48-94`). `version` is the same value the node's next map would carry (03 §5.5);
zeropoint does not use it.

### 2.1 `GateConfig` (`core/api/api.go:457-468`)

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

### 2.2 `GateRoute` (`core/api/api.go:437-455`)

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
| `geo` | string | omitempty | country rule (non-empty means fail closed in v0.2.1) |
| `deny_anonymizers` | bool | omitempty | if true, fail closed in v0.2.1 |
| `review_at` | time | RFC 3339 nanoseconds | review date |
| `extra` | map | omitempty | never set by v0.2.1 |

**Route selection** (`server/coord/gate.go:73-88`). A route is included if all of these hold, in store order
(ascending route ID):

- `status == "active"`,
- `now < review_at`,
- its gate is this node (`gate_node_id == caller`) **or** this node's tranche (`gate_tranche_id == caller.tranche`),
- the target node exists and is `Active`.

Routes whose target is inactive are silently omitted, so they fail closed.

Example:

```json
{"version":1795162008123,"issued":"2026-11-20T09:00:00.123456789Z","lease_expires":"2026-11-20T09:10:00.123456789Z",
 "gate_domain":"gate.example.net","sign_in_url":"https://control.example.net/zp/authorize",
 "assertion_key":"q1b7...32 bytes...=","mesh_root":"MIIB...DER...",
 "routes":[{"id":"r_01","host":"calendar.gate.example.net","target_fqdn":"cal.cloud.mesh.example.net",
   "target_ip":"10.97.0.7","target_port":8443,"upstream_scheme":"https","access":"user",
   "paths":["/"],"review_at":"2027-05-01T00:00:00Z"}]}
```

---

## 3. Client daemon `gate` socket call (normative for the client)

The client daemon MUST implement the socket command `gate`, so that zeropoint never holds the node key
(`client/daemon/socket.go:93-98`, `client/daemon/daemon.go:1042-1051`).

**Transport.** The control socket is a Unix stream socket, by default `/var/run/subspace.sock`. Zeropoint's flag
is `--socket`. The exchange is:

- zeropoint writes one JSON object,
- the daemon replies with one JSON object (newline-terminated by `json.Encoder`),
- the connection is then closed.

Zeropoint sets a 30 s deadline, and so does the daemon.

**Request**, exactly as zeropoint sends it (`zeropoint/cmd/zeropoint/main.go:79`):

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
```

Zeropoint reads only `gate` and `error` (`zeropoint/cmd/zeropoint/main.go:82-95`):

- a non-empty `error` is a failure,
- an absent or `null` `gate` is a failure (`daemon returned no gate configuration`).

**Daemon obligations:**

1. On `gate`, call `POST /api/v1/node/gate` with the node certificate. v0.2.1 uses a 20 s timeout and keeps no
   cache, so every call goes to the coordinator.
2. Return the decoded `GateConfig` unchanged. Every field in §2.1 and §2.2 must survive the round trip.
3. On non-200 responses, return the error text as `coordinator: <error> (HTTP <code>)`.
4. With no tunnel session, return `the tunnel is down (subspace up)`.
5. The daemon does **not** itself check that it is in a gate tranche; the coordinator enforces that.

**Other client obligations to zeropoint:**

- Keep the tunnel up and the gate node's map current. Zeropoint reaches targets by dialing
  `target_ip:target_port` with ordinary sockets (5 s dial timeout), so the OS must route mesh addresses through
  the subspace interface.
- On the **target** node, admit the gate node on routed ports (see `04`).
- Grant socket access to the zeropoint service user (group `subspace`; see `12`).
- For `upstream_scheme = https`, the target serves a mesh **service certificate** (see `01`, `03`
  `/api/v1/node/service-cert`). Zeropoint verifies it as follows (`zeropoint/gate/gate.go:139-177`):
  - the chain must verify to `mesh_root` (default `x509.Verify` options: ServerAuth EKU, current time),
  - one of the DNS SANs must equal `target_fqdn` or end with `"." + target_fqdn`.

**Refresh (informative):** zeropoint fetches at startup and then every `--refresh` (default 30 s). On failure it
keeps the cached config until `lease_expires`. With no config, or after the lease, it answers 503
`gate configuration unavailable` (`zeropoint/gate/gate.go:82-118`, `zeropoint/gate/gate.go:221-225`).

---

## 4. `GET /zp/authorize` (coordinator web)

Source: `server/web/web.go:619-641`, `server/coord/gate.go:98-143`.

Zeropoint redirects a top-level navigation that has no session to `sign_in_url` with **302**
(`zeropoint/gate/gate.go:374-387`):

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
| `return` | path to return to on the route. If it does not start with `/`, or starts with `//`, it is replaced by `/`. |

**Coordinator behavior:**

1. **No web session:** 303 to `/?next=` + url.QueryEscape(request URI). The sign-in page returns there afterwards;
   see `02`.
2. **Route check:** look up an active route with `RouteHost(r) == host` and `now < review_at`, where
   `RouteHost(r) = r.host + "." + gate_domain` (exact byte compare; route `host` labels are unique in the store,
   `server/db/db.go:362-364`). The user ID must be in `allowed_users`, or in the members of a
   group whose ID is in `allowed_groups`. The `return` parameter is normalized (rule in the table above) before
   these checks; the order of the error checks is: route key, `state`, route lookup/`public`, membership
   (`server/coord/gate.go:100-131`).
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

Note: the coordinator also signs assertions for `access == mesh` routes; it rejects only `public`. Zeropoint v0.2.1
answers `mesh` routes with 403 before any redirect, so in practice this is unreachable.

---

## 5. Assertion (normative)

Source: `core/api/api.go:470-527`, `server/coord/gate.go:132-142`.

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

`VerifyAssertion(key, token, aud, now)` (`core/api/api.go:499-524`). Any verifier MUST apply all of these:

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

The callback is `POST /_zp/callback`, on `user` routes only (`zeropoint/gate/gate.go:389-438`). Zeropoint
processes it as follows:

1. The request body is limited to 16 KiB and parsed as a form.
2. The `state` form field MUST equal the `__Host-zp_state` cookie (constant-time compare).
3. `VerifyAssertion(cfg.assertion_key, assertion, route.host, now)` must pass, and `nonce` must equal the state
   cookie.
4. `jti` must not be in the in-memory replay cache. Entries are kept until `exp + 1 min`.
5. Zeropoint then sets a session cookie:
   - name `__Host-zp_session`, value HMAC-SHA256 with a per-process random key,
   - Secure, HttpOnly, SameSite=Lax, Path /,
   - expiry `min(session_max, now + 15 min)`, or `now + 15 min` if `session_max` is zero.
6. It clears the state cookie (`Max-Age=-1`) and redirects with 303 to the `return` form field. A `return` that
   does not start with `/`, starts with `//`, or contains `\`, CR or LF is replaced by `/`
   (`zeropoint/gate/gate.go:433-437`). The coordinator's own normalization (§4) does not reject `\`, CR or LF;
   zeropoint does.

Errors:

| Status | Text | When |
|---|---|---|
| 405 | | method other than POST |
| 400 | | form parse failed |
| 403 | `sign-in state mismatch; start again` | state field and cookie differ |
| 403 | `sign-in failed` | assertion rejected |
| 403 | `sign-in failed (replayed)` | `jti` already used |

---

## 6. Constants

| Name | Value | Source |
|---|---|---|
| `GateLease` | 10 min | `server/coord/gate.go:22` |
| `RouteSessionTTL` | 15 min | `server/coord/gate.go:25` |
| `MaxAssertionLifetime` | 60 s | `core/api/api.go:489` |
| Assertion context | `"subspace-zeropoint-assertion-v1\x00"` | `core/api/api.go:486` |
| `state` max length (coordinator) | 128 bytes | `server/coord/gate.go:105` |
| Zeropoint refresh | 30 s | `zeropoint/cmd/zeropoint/main.go:125` |
| Zeropoint default socket | `/var/run/subspace.sock` | `zeropoint/cmd/zeropoint/main.go:118` |

## 7. Zeropoint request handling (informative)

Source: `zeropoint/gate/gate.go:211-327`, `zeropoint/gate/gate.go:440-538`.

**Hosts:**

- An unknown host is 404.
- The apex `gate_domain` returns `zeropoint\n`.
- The server always sends HSTS.

**Request checks:**

- The jail is checked first, then the per-(route, IP) rate. A request over the rate is a strike and gets 429.
- Default rate is 20/s with burst 40. Default jail is 30 strikes in 10 min, which jails the client for 10 min.
- `geo` or `deny_anonymizers` → 403 (no data in v0.2.1).
- Path or method not allowed → strike, then 404.
- `mesh` access → 403.

**Proxying:**

- Proxied requests keep `Host`.
- Zeropoint strips client `Forwarded`, `X-Forwarded-*`, `X-Real-IP` and `Zeropoint-*` headers, and
  `__Host-zp_*` cookies.
- It sets `Forwarded: for=<ip>;proto=https;host=<host>` (IPv6 written as `"[ip]"`), `Zeropoint-Client-IP`, and
  `Zeropoint-User` for `user` routes.

**Errors and TLS:**

- An upstream failure gives 502 `upstream unavailable`.
- TLS: ACME TLS-ALPN-01 per route host and for `gate_domain`, or a static certificate via `--tls-cert/--tls-key`.

## 8. Docs vs. code

- spec §3e `mesh` access: in v0.2.1, zeropoint fails `mesh` routes closed with 403. There is no local-daemon
  device assertion, and the client daemon has no loopback assertion endpoint.
- spec §3e "persisted `jti` replay cache": v0.2.1's cache is in memory only. Sessions are also lost on restart,
  because the HMAC key is per process.
- spec §3e "coordinator down: … `user` routes keep existing sessions until their TTL": v0.2.1 refuses everything,
  existing sessions included, once `lease_expires` passes (10 min after the last successful fetch).
- spec §3e "talks to the coordinator over mTLS with its host's node identity cert": v0.2.1 zeropoint never
  connects to the coordinator. It goes through the daemon socket (§3).

## 9. Open questions

- `GateRoute.extra` is defined but never populated. Its intended keys are unknown.
- (Resolved) Route host matching in `/zp/authorize` is case-sensitive, while zeropoint lowercases incoming `Host`.
  This cannot disagree in v0.2.1: route labels pass `validate.Label` (lowercase letters, digits, inner hyphens
  only, `core/model/model.go:507`, `core/validate/validate.go:26-41`) and `gate_domain` passes `validate.Domain`
  (every label lowercase, `core/validate/validate.go:46-60`). A coordinator MUST keep both lowercase.
