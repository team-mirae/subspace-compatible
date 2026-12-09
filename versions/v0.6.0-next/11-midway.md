<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 11. midway contracts: gate config, assertions, `/zp/authorize`, daemon `gate` call

Release: **v0.6.0-next** (commit `fded081`, branch `next`, no tag). Citations are `path:LINE` relative to commit
`fded081` (branch `next`).

`midway` is the inbound gate (until v0.5.14 named `zeropoint`; the code moved from `zeropoint/` to `midway/`, the
binary is `midway`, entry point `midway/cmd/midway`, package `midway/gate`). It is a separate binary that runs
next to a `subspace` daemon enrolled in a **gate tranche**. This document specifies only what the **coordinator**
(`master`) and the **client** must provide so that the real fded081 midway works. Midway's own behavior is
described where it constrains the other two (marked informative where it does not).

The rename changed the binary, its group, its data directory, the headers it sets upstream and its landing
text; it did **not** change any name on the wire between components or in the browser: the coordinator path
`/zp/authorize`, the callback `/_zp/callback`, the cookies `__Host-zp_state` and `__Host-zp_session`, the
reserved DNS labels `_zp` and `zeropoint` (`core/validate/validate.go:18`), the assertion context
`"subspace-zeropoint-assertion-v1\x00"`, the state-MAC context `"zp-state\x00"`, the page template
`zp_post.html` and its script `zp.js` all keep their names. `midway` is not a reserved label.

Changes since v0.5.12 in this chapter (v0.5.13, v0.5.14 and the redesign):

- names: default gate-socket group `midway` (§3); upstream headers `Midway-User` and `Midway-Client-IP`, and
  client headers starting `Midway-` (no longer `Zeropoint-`) are stripped (§7); the gate domain's apex
  answers `midway\n`; data directory `/var/lib/midway`;
- sign-in: a navigation that another route's or site's page started gets a link page instead of a redirect;
  the gate's redirect carries `Referrer-Policy: origin`; `/zp/authorize` posts the assertion by itself only
  for a browser coming from the route or from the coordinator, else it shows a confirm button (§4);
- request handling (§7): a client's or site's 6to4/NAT64 address counts as the IPv4 address it carries; an
  upstream may take 5 minutes to start its answer, but past one minute only 64 requests per site wait on
  (others: 504); a minimum transfer rate; no write deadline on an HTTP/2 stream before the first write; at
  most 64 WebSockets per site; a full listener closes a busy connection of a site over its fair share; a
  change of the revoked serials replaces a route's upstream connections (and ends its WebSockets) only when
  a certificate they were opened with is newly revoked.

The coordinator's gate endpoint, the `GateConfig` format, the assertion format and the daemon's `gate` call are
unchanged from v0.5.12 apart from the TLS name and pinned key the daemon uses to reach the coordinator (03, 06).

Related documents:

- Routes as policy objects, and how the target's packet filter admits the gate node on routed ports:
  `04-netmap-and-policy.md`.
- The route-assertion key, the mesh root and revoked certificate serials: `01-pki.md`, `04-netmap-and-policy.md`.
- Web sessions and sign-in (`/?next=`): `02-enrollment-and-web.md`.
- Daemon socket framing and authorization: `12-local-interfaces.md`.

---

## 1. Data flow overview (informative)

```
midway ──unix socket {"cmd":"gate","known_version":N}──▶ subspace daemon ──mTLS POST /api/v1/node/gate──▶ master
       (/var/run/subspace-gate.sock, group midway; held until the configuration changes)
browser ──▶ midway (route, no session) ──302──▶ https://<control_host>/zp/authorize?host&return&state
        ──(sign-in)──▶ form POST (by itself, or after a click) ──▶ https://<route host>/_zp/callback ──303──▶ <return>
midway ──plain TCP (http) or TLS (https) via the mesh (WireGuard)──▶ <target mesh IP>:<port>
```

---

## 2. `POST /api/v1/node/gate`

Source: `master/coord/gate.go:50-184`, `master/coord/nodeapi.go:41`.

- **Method:** `POST`. There is no GET handler, and a GET returns 405 from the Go mux.
  Note: the path constant is named `PathGateConfig` (`core/api/api.go:691-692`).
- **Authentication:** node mTLS (`nodeAuth`). The daemon reaches the coordinator under its mesh TLS name
  `master.<mesh_domain>` and trusts only the pinned mesh root (03), so the gate configuration — and with it
  `assertion_key` and `mesh_root` — is bound to the mesh root.
- **Request body:** a `GateConfigRequest` JSON object (§2.3), or nothing. The coordinator MUST accept an empty
  body, a body of white space only and `{}` as a request without a version, answered at once. The body must
  arrive within 15 s and is read up to 1 MiB (`readBody`, `master/coord/nodeapi.go:57-89`); a body that can't
  be read or isn't a JSON object of the right shape is 400.
- **Rate limit:** per node, a bucket of 20 requests refilled with one every 5 s (`limitGateConfig`,
  `master/coord/limits.go:71`). Over it: 429 with `Retry-After: <seconds>` and
  `{"error":"too many requests; try again in <N>s"}` (`master/coord/limits.go:230-234`; 03 has the limiter's
  rules). A gate that asks once every 30 s, or long-polls (§2.3), stays far below it.
- **Who may fetch:** the caller MUST meet all of these:
  - strict identity (else 409),
  - in a tranche with `gate = true`,
  - `Active` (not quarantined, disabled or key-expired; see `04`).

  Otherwise the coordinator returns 403.

Note: a tranche created with `gate` is always `exposed` (`master/coord/coord.go:321`).

| Status | Body |
|---|---|
| 200 | `GateConfig` |
| 204 | none: a long-poll (§2.3) reached its deadline and the configuration is still the one the caller named |
| 400 | `{"error":"malformed request"}`: the body didn't arrive in time or isn't a `GateConfigRequest` |
| 401 | node auth errors |
| 403 | `{"error":"only active nodes in a gate tranche get route configuration"}` |
| 409 | `{"error":"node identity changed; renew first"}` |
| 429 | `{"error":"too many requests; try again in <N>s"}` with `Retry-After: <N>`: the per-node rate limit |
| 429 | `{"error":"replaced by a newer poll from this node"}` with `Retry-After: 1`: a waiting long-poll was replaced (§2.3) |
| 503 | `{"error":"route assertion key not ready"}`: no route-assertion key (`EnsureRouteKey` runs at startup, `master/cmd/master/main.go:307`) |

Checks run in this order: node authentication (401), rate limit (429), strict identity (409), route key
present (503), body (400), gate tranche and `Active` (403) (`master/coord/nodeapi.go:41`,
`master/coord/gate.go:67-104`). The last check is repeated every time a waiting long-poll wakes, so a poll
held for a node that is disabled or moved out of the gate tranche meanwhile ends with 403.

### 2.1 `GateConfig` (`core/api/api.go:734-758`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `version` | uint64 | number | identifies the configuration apart from its two times; never 0. A digest (below), to be compared for equality only |
| `issued` | time | RFC 3339 nanoseconds, UTC | when issued |
| `lease_expires` | time | RFC 3339 nanoseconds, UTC | `issued + GateLease` (10 min, `master/coord/gate.go:26`, `master/coord/gate.go:146`). Midway refuses **everything** after this. |
| `gate_domain` | string | | `gate_domain` deployment variable |
| `sign_in_url` | string | | `https://<control_host>/zp/authorize` |
| `assertion_key` | bytes | standard base64 (32-byte raw Ed25519 public key) | route-assertion public key (still Ed25519, not sx1) |
| `mesh_root` | bytes | standard base64 of DER | mesh root CA certificate (X.509, ECDSA P-256) |
| `routes` | array of GateRoute | never `null`; `[]` when empty | routes this node serves |
| `callback_origin` | string | omitempty | the origin the coordinator's sign-in page posts assertions from, `https://<control_host>` (the coordinator's own origin, `master/coord/gate.go:146-148`). Midway refuses a sign-in callback whose `Origin` header is anything else (§5.4). fded081 always sends it |
| `revoked_serials` | array of string | omitempty | hex serials (lowercase, no leading zeros, Go `big.Int.Text(16)`) of mesh certificates upstreams must not present; the same list as the network map's (`revokedSerials`, `master/coord/netmap.go:524-561`, built once per mesh view, `master/coord/mesh.go:68`; see 04) |

`revoked_serials` lists, sorted and without duplicates, every unexpired certificate on record for each node
that is not `Active` (its node certificate, superseded ones included, and its service certificates), plus
every unexpired certificate revoked or retired before its expiry (issued for an owner or tranche the node no
longer has, or to a node since deleted); 01 §7 and 04 have the rules. It is the same list for every gate,
built once per change of the mesh. The coordinator MUST send it; midway MUST treat an absent list as empty
(`api.NewRevokedSet`, which lowercases each entry, `core/api/api.go:760-775`).

**`version`.** The coordinator MUST give two configurations the same `version` exactly when they agree in every
field other than `version`, `issued` and `lease_expires` (routes, keys, gate domain, sign-in URL, callback
origin, revoked serials), whenever and by whichever coordinator process they are built, and MUST NOT send 0.
The long-poll of §2.3 and the daemon's `gate` call (§3) rely on this: a `version` that changed with time
alone would answer every poll at once, and one that didn't change with the routes would withhold them.
fded081 computes it as the first 8 bytes (big-endian) of SHA-256 over the Go `encoding/json` encoding of
the `GateConfig` with `version` 0 and both times at Go's zero time, replacing a result of 0 by 1
(`master/coord/gate.go:175-182`). Midway and the daemon never recompute it; they MUST compare it for
equality only and MUST NOT order versions (a newer configuration may have a smaller one).

### 2.2 `GateRoute` (`core/api/api.go:711-732`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `id` | string | | route ID |
| `host` | string | | full public name `<label>.<gate_domain>` |
| `target_fqdn` | string | | target node FQDN `<node>.<tranche>.<mesh_domain>` |
| `target_ip` | netip.Addr | text (e.g. `"192.0.2.7"`) | target mesh IPv4 |
| `target_port` | uint16 | | upstream port |
| `upstream_scheme` | string | | `http` or `https` |
| `access` | string | | `public`, `user` or `mesh` |
| `paths` | []string | always present, non-empty (store validation) | path-prefix allowlist |
| `methods` | []string | omitempty | method allowlist, compared without regard to case; absent means GET and HEAD. Each is one of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` in any case (`core/model/model.go:733-734`) |
| `body_limit` | int64 | omitempty | max request body bytes; absent means unlimited |
| `rate` | string | omitempty | `N/s`, `N/m` or `N/h` requests per client; absent means midway's default (20/s). `N` is a plain decimal number above 0: digits with at most one point, no sign, exponent, `Inf` or `NaN` (`CheckRate`, `core/model/model.go:759-781`) |
| `jail` | string | omitempty | `N/<Go duration>`: `N` strikes within the duration jail a client for the duration; absent means midway's default (30/10m). `N` is a whole number above 0 (digits only) and the duration is above 0 (`CheckJail`, `core/model/model.go:783-797`) |
| `geo` | string | omitempty | country rule (non-empty means fail closed at fded081) |
| `deny_anonymizers` | bool | omitempty | if true, fail closed at fded081 |
| `review_at` | time | RFC 3339 nanoseconds | review date |
| `cross_origin` | bool | omitempty | on a `user` or `mesh` route: pages of other origins may send state-changing requests and open WebSockets (§7). Absent means they are refused |
| `compress` | bool | omitempty | midway may gzip compressible responses the upstream sent uncompressed (§7). The coordinator sends `true` only for `access = public` routes, whatever the stored row says (`master/coord/gate.go:171-173`); midway ignores it on any other route |
| `extra` | map | omitempty | never set at fded081 |

**Route selection** (`master/coord/gate.go:149-174`). A route is included if all of these hold, in store order
(ascending route ID):

- `status == "active"`,
- `now < review_at`,
- its gate is this node (`gate_node_id == caller`) **or** this node's tranche (`gate_tranche_id == caller.tranche`),
- its `rate`, `jail` and `methods` pass the checks in the table above (`Route.CheckRules`,
  `core/model/model.go:736-757`),
- the target node exists and is `Active`.

Routes whose target is inactive are silently omitted, so they fail closed.

**Rules that can't be read.** Both sides fail closed, and a replacement MUST do the same on its side:

- The coordinator MUST NOT store an **active** route whose rules fail the checks (a disabled one may keep
  them; `Route.Validate`, `core/model/model.go:718-725`), MUST refuse `compress` on a route that isn't
  `public` (`core/model/model.go:712-714`), and MUST leave an active route stored with such a rule (from
  before the checks existed) out of every `GateConfig` until it is corrected.
- Midway does not serve a route whose `rate` or `jail` it can't parse (503 `route misconfigured`), nor one
  whose `host` is not exactly one lowercase DNS label directly under a valid `gate_domain` (no table entry
  and no certificate; §7). `midway routes` lists both kinds as `not served: "<host>": <reason>`.

### 2.3 Long-poll: `GateConfigRequest`

Source: `core/api/api.go:694-709`, `master/coord/gate.go:86-134`.

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `known_version` | uint64 | number, omitempty | `version` of the `GateConfig` the caller holds |
| `lease_expires` | time | RFC 3339, omitted when zero | `lease_expires` of that same `GateConfig`, as received |

A request **polls** when `known_version` is not 0 **and** `lease_expires` is not the zero time. Any other
request (no body, `{}`, only one of the two) is answered at once with 200 and the configuration.

For a polling request the coordinator builds the caller's current configuration `cfg` (with `issued` = now)
and answers **200 with `cfg` at once** if any of these holds (`master/coord/gate.go:108-112`):

- `cfg.version != known_version`: the configuration changed;
- `now >= lease_expires − 5 min` (half of `GateLease`): the lease the caller holds is half over, so it gets a
  new one;
- `lease_expires > cfg.lease_expires`: the lease named ends later than one given now would, so it is not one
  of this coordinator's.

Otherwise it holds the request and evaluates the same conditions again whenever the store changes, a route's
review date or a node's keys expire, or the named lease reaches its half. The hold ends without a configuration in three ways:

| Event | Answer |
|---|---|
| the long-poll deadline, 55 s after the request's body was read (`Coordinator.LongPoll`, `api.DefaultLongPoll`, `core/api/api.go:49`) | **204**, no body. The caller keeps what it has, lease included: a 204 does **not** extend the lease |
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
- A caller MUST tolerate a 200 that carries the version it named (the coordinator sends one at half of the
  lease) and MUST then not ask again at once: wait about 30 s, or pace as midway does (§3, Refresh).

Example (placeholder names and documentation values):

```json
{"version":10449310297581043718,"issued":"2026-12-04T09:00:00.123456789Z","lease_expires":"2026-12-04T09:10:00.123456789Z",
 "gate_domain":"gate.example.net","sign_in_url":"https://control.example.net/zp/authorize",
 "assertion_key":"q1b7...32 bytes...=","mesh_root":"MIIB...DER...",
 "routes":[{"id":"r_01","host":"calendar.gate.example.net","target_fqdn":"cal.cloud.mesh.example.net",
   "target_ip":"192.0.2.7","target_port":8443,"upstream_scheme":"https","access":"user",
   "paths":["/"],"review_at":"2027-05-01T00:00:00Z"}],
 "callback_origin":"https://control.example.net",
 "revoked_serials":["1f3a9c0e5d"]}
```

**Interop note:** `version` uses the full range of a uint64. A JSON reader that goes through IEEE doubles
(above 2^53) corrupts it and then never sees "unchanged"; parse it as a 64-bit unsigned integer.

A polling request for that configuration:

```json
{"known_version":10449310297581043718,"lease_expires":"2026-12-04T09:10:00.123456789Z"}
```

---

## 3. Client daemon `gate` socket call (normative for the client)

The client daemon MUST implement the socket command `gate`, so that midway never holds the node key
(`client/daemon/socket.go:297-298`, `client/daemon/gate.go:48-104`). Only a node that serves as a gate needs
it in practice, but the command and the gate socket are part of every Linux daemon's socket protocol (12).

**Sockets.** The daemon answers `gate` on two Unix stream sockets (`client/daemon/daemon.go:61-83`,
`client/daemon/daemon.go:210-263`, `client/daemon/socket.go:81-99`):

| Socket | Default path | Daemon flag (`subspace daemon`) | Access | Commands |
|---|---|---|---|---|
| gate socket | `/var/run/subspace-gate.sock` | `-gate-socket PATH` (empty disables it) | owner root; group `-gate-group` (default **`midway`**, `DefaultGateGroup`, `client/daemon/daemon.go:79-83`) with mode 0660 if that group exists when the daemon starts and the chown succeeds, else mode 0600 | `gate` only; any other `cmd` gets `{"status":{…},"error":"this socket only answers gate"}`. No peer-credential check. |
| CLI socket | `/var/run/subspace.sock` | `-socket PATH` | group `subspace` (Linux) / `admin` (macOS), see 12 §12.2.1 | all commands; `gate` is allowed for every caller that can connect |

- Midway uses the **gate socket** by default (`midway/cmd/midway/main.go:41-44`,
  `midway/cmd/midway/main.go:148`, `midway/cmd/midway/main.go:181`). A replacement client MUST serve
  `gate` on the gate socket at its default path (unless disabled by flag), and MUST keep serving it on the CLI
  socket too, for midway instances started with `--socket /var/run/subspace.sock`.
- The group is looked up once, when the socket is created (`listenSocket`, `client/daemon/daemon.go:245-262`):
  a group created after the daemon started takes effect only at the daemon's next start.
- If the gate socket cannot be created, the daemon logs `gate socket unavailable` and runs without it.
- The daemon first refuses to start at all while another daemon answers `status` on the CLI socket
  (`CheckNoOtherDaemon`, `client/daemon/socket.go:372-388`, `client/daemon/daemon.go:199`; 12). Otherwise it
  removes any existing file at each path before listening, so the sockets are recreated on every start and
  after a self re-exec (`reexec`, 12 §12.2.4).

**Exchange.** Midway writes one JSON object, the daemon replies with one JSON object (newline-terminated by
`json.Encoder`), and the connection is then closed.

**Request**, exactly as midway sends it (`midway/cmd/midway/main.go:95-98`,
`midway/cmd/midway/main.go:124`):

```json
{"cmd":"gate"}
{"cmd":"gate","known_version":10449310297581043718}
```

`known_version` (`client/daemon/socket.go:31-36`) is the `version` of the `GateConfig` midway holds. It is left
out (Go `omitempty`; 0 means the same) when midway wants the configuration whatever its version: at startup,
for `midway routes`, and in the second half of its lease (Refresh, below).

**Response.** The daemon's generic `Response` object (`client/daemon/socket.go:40-54`):

- `status` is always present but, for `gate`, is the Go zero `Status` (the daemon does not fill it for this op;
  12 §12.2.4); midway ignores it.
- On success: `"gate": <GateConfig>`.
- `"unchanged": true` and no `gate`: the configuration is still the one the request named. Only ever sent in
  answer to a request with a non-zero `known_version`.
- On failure: `"error": "<text>"` and no `gate`.

```json
{"status":{...},"gate":{"version":10449310297581043718,"issued":"...","lease_expires":"...", ... }}
{"status":{...},"unchanged":true}
{"status":{...},"error":"the tunnel is down (subspace up)"}
{"status":{...},"error":"coordinator: only active nodes in a gate tranche get route configuration (HTTP 403)"}
```

Midway reads only `error`, `gate` and `unchanged`, in that order (`midway/cmd/midway/main.go:100-143`):

- a non-empty `error` is a failure,
- otherwise a non-null `gate` is the configuration, and midway takes it on even if its `version` is the
  one it named (that is how its lease is renewed),
- otherwise `unchanged: true` means it keeps what it has. Its lease is **not** extended. In answer to a
  request without `known_version` it is a failure (`midway/gate/gate.go:194-198`),
- anything else is a failure (`daemon returned no gate configuration`),
- a connect failure is reported as `subspace daemon socket <path>: <err> (is midway's user in the midway
  group?)` (`midway/cmd/midway/main.go:112-115`).

**Timing and bounds** (`client/daemon/socket.go:160-251`, `client/daemon/gate.go:16-28`):

| What | Value |
|---|---|
| Request size | at most 64 KiB; a larger one gets `{"status":{…},"error":"request too large"}` |
| Time to send the request | 10 s from accept |
| Time for the daemon to answer | 30 s; 85 s for a `gate` with a non-zero `known_version` (`gateCallWait`) |
| Connections served at once | gate socket: 8; CLI socket: 32 from group members and 16 from root, counted separately. One more gets `{"status":{…},"error":"the daemon is answering too many callers; try again in a moment"}` and is closed |
| Callers waiting for a change at once | 4, both sockets together (`maxGateWaiters`); one more is answered at once with the whole configuration |
| Midway's own deadline for the call | 30 s without `known_version`, 100 s with it (`midway/cmd/midway/main.go:77-84`, `midway/cmd/midway/main.go:119-123`) |

**Daemon obligations:**

1. With no tunnel session, return `the tunnel is down (subspace up)` (`client/daemon/daemon.go:1697-1706`).
2. **Fetch at once** when the request has no `known_version` (or 0), when the daemon has not handed out a
   configuration since it started or since `logout`, when `known_version` is not the `version` of the
   configuration it handed out last, or when 4 callers already wait: `POST /api/v1/node/gate` with the node
   certificate and a body without `known_version` and `lease_expires` (fded081 sends `{}`), 20 s timeout.
   Return the decoded `GateConfig` and remember it as the one handed out
   (`client/daemon/gate.go:62-74`, `client/daemon/gate.go:106-121`).
3. **Wait for a change** otherwise: long-poll the coordinator (§2.3) with `known_version` and `lease_expires`
   taken from the configuration handed out last, exactly as received, with a 75 s timeout (55 s hold plus
   20 s). The daemon runs **one** such poll at a time and every caller that waits shares it, because the
   coordinator keeps one poll per node and ends the older with 429
   (`client/daemon/gate.go:75-82`, `client/daemon/gate.go:123-144`, `client/control/control.go:503-524`).
   Then:
   - 200: remember the new configuration as the one handed out and return it as `gate`;
   - 204: return `unchanged: true`;
   - the poll hasn't ended after 80 s: return `unchanged: true` (`client/daemon/gate.go:83-96`);
   - anything else: return the error.
4. Return the decoded `GateConfig` unchanged. Every field in §2.1 and §2.2, `revoked_serials`, `callback_origin`,
   `cross_origin` and `compress` included, must survive the round trip, and `version` must survive exactly (see
   the interop note in §2.3).
5. On non-200/204 responses, return the error text as `coordinator: <error> (HTTP <code>)`
   (`client/control/control.go:184`, `client/control/control.go:236-244`).
6. The daemon does **not** itself check that it is in a gate tranche; the coordinator enforces that.
7. `logout` forgets the configuration handed out (`client/daemon/daemon.go:1389-1391`): the next enrollment
   may be with another coordinator.

A replacement client:

- MUST accept `known_version` in the request. It MAY ignore it and answer every `gate` at once with the
  configuration: midway then asks every `--refresh` (30 s).
- MUST NOT answer `unchanged` to a request without a non-zero `known_version`, and MUST NOT answer `unchanged`
  unless the coordinator's configuration for this node was, at some point during the call, still at the
  version named (a 204 to a poll that named it, or a poll for it still being held). In particular it MUST
  NOT answer `unchanged` from a cache without asking the coordinator: `unchanged` tells midway that no
  route, key or revoked serial has changed.
- MUST answer a held call before midway's 100 s deadline for it; fded081 answers within 85 s.
- MUST NOT send a coordinator poll that names a version and lease from two different configurations, or a
  lease other than the one it received with that version (§2.3).

**Other client obligations to midway:**

- Keep the tunnel up and the gate node's map current. Midway reaches targets by dialing
  `target_ip:target_port` with ordinary sockets (5 s dial timeout), so the OS must route mesh addresses through
  the subspace interface.
- On the **target** node, admit the gate node on routed ports (see `04`).
- Give the midway service user access to the gate socket: create the `midway` group (or whatever
  `-gate-group` names) **before the daemon starts** and put the user in it. It does not need the CLI group
  `subspace`. `subspace install` does not create this group (12); the reference host script creates group and
  user `midway` before installing the daemon (`deploy/next/install-midway.sh:26-29`).
- A gate node gets no SSH certificates: the coordinator refuses `sshcert` for any node in a gate tranche with
  `gate nodes get no SSH certificates` (`master/coord/ssh.go:232-238`; 09).
- For `upstream_scheme = https`, the target serves a mesh **service certificate** (see `01`, `03`
  `/api/v1/node/service-cert`). Midway verifies it as follows (`verifyUpstream`,
  `midway/gate/proxy.go:174-198`), on every new connection and also when a TLS session is resumed
  (`midway/gate/proxy.go:120-144`):
  - the chain must verify to `mesh_root` (default `x509.Verify` options: ServerAuth EKU, current time), with the
    other presented certificates as intermediates,
  - the leaf's serial MUST NOT be in `revoked_serials` (`upstream certificate is revoked`),
  - one of the leaf's DNS SANs must equal `target_fqdn` or end with `"." + target_fqdn`.

  A route keeps its upstream connections across refreshes for as long as its scheme, target address,
  `target_fqdn` and (for https) `mesh_root` stay the same (`upstreamKey`, `midway/gate/proxy.go:35-85`,
  `midway/gate/gate.go:280-288`). A change of `revoked_serials` applies at once to every new handshake on the
  existing transport, but replaces the transport (closing its connections and the route's WebSockets) only
  when the serial of a certificate one of its connections was opened with is among the new list, or when it
  has accepted more than 64 different certificates (`upstream.admit`, `maxAccepted`,
  `midway/gate/proxy.go:53-57`, `midway/gate/proxy.go:149-172`). So a newly revoked serial takes effect for
  the next request; revoking an unrelated certificate (deleting any node) no longer ends every WebSocket.

**Refresh (informative)** (`midway/gate/gate.go:186-238`, `midway/gate/gate.go:355-407`):

- Midway fetches at startup and then calls the daemon again and again, at most once per `--refresh`
  (default 30 s) on average, with two calls saved up. A call the daemon held for 30 s or longer is followed
  by the next at once, so a route change reaches midway when it is made; a daemon that answers at once is
  asked every 30 s.
- It names its `version` only during the first half of the lease, measured from when the configuration
  arrived by its own clock, and only if that half is at least 3 minutes. Otherwise it asks for the whole
  configuration (no `known_version`), so the lease is renewed well before it ends whatever the daemon does.
- On failure it keeps the cached config until `lease_expires`. With no config, or after the lease, it
  answers 503 `gate configuration unavailable` (`midway/gate/gate.go:542-545`), and it also closes every open
  upgraded connection (WebSocket) when the lease ends (§7).

---

## 4. `GET /zp/authorize` (coordinator web)

Source: `master/web/web.go:968-1022`, `master/coord/gate.go:186-231`.

**The gate's side** (`startSignIn`, `midway/gate/session.go:78-108`). Midway answers a request on a `user` route
that has no session as follows:

1. Not a top-level navigation (a GET with `Sec-Fetch-Mode: navigate`, or with an `Accept` header containing
   `text/html`): 401 `sign-in required`.
2. A navigation whose `Sec-Fetch-Site` is `cross-site` or `same-site` (started by another site's page, or
   another route's, since routes are same-site with each other): **401 with a link page** and no state
   cookie (`signInPage`, `midway/gate/session.go:110-129`). The page is `text/html; charset=utf-8` with
   `Cache-Control: no-store`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
   `Referrer-Policy: origin` and CSP `default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none';
   form-action 'none'; base-uri 'none'`; it says `<host> needs you to sign in.` and links to the request URI
   (or `/` if that is not a safe return path, §5.4) on the route itself. Following the link is a navigation of
   the route's own origin, which then takes step 3.
3. Any other navigation (`Sec-Fetch-Site` `same-origin`, `none` or absent): **302** to `sign_in_url`, with
   `Referrer-Policy: origin` on the 302 so that the browser's request to the coordinator carries
   `Referer: https://<route host>/` (the origin only):

```
<sign_in_url>?host=<route host>&return=<request URI>&state=<state>
```

- The query is `url.Values.Encode()`, so the keys are sorted.
- `state` is 24 random bytes, base64url without padding (32 chars). It is also set as cookie `__Host-zp_state`
  (Secure, HttpOnly, SameSite=None, Max-Age 600, Path /). The cookie's value is `<state>.<mac>`, where `mac`
  is base64url (no padding) of HMAC-SHA256 under the gate's per-process key over
  `"zp-state\x00" ‖ <route host> ‖ "\x00" ‖ <state>` (`midway/gate/session.go:131-144`); the query's `state`
  is the bare value. The coordinator never sees the cookie.

**Query parameters:**

| Param | Meaning |
|---|---|
| `host` | the route's full public name. It MUST equal `<label>.<gate_domain>` of an active route exactly (case-sensitive). |
| `state` | nonce. Required, 1–128 bytes. It becomes the assertion `nonce`. |
| `return` | path to return to on the route. If it does not start with `/`, starts with `//`, or contains a control byte (`< 0x20`, `0x7f`) or `\`, it is replaced by `/` (`plainPath`, `master/web/web.go:228-238`). |

**Coordinator behavior:**

1. **No web session:** 303 to `/?next=` + url.QueryEscape(request URI). `/zp/authorize` is one of the pages
   sign-in may return to (`master/web/web.go:207-226`); see `02`.
2. **Route check:** look up an active route with `RouteHost(r) == host` and `now < review_at`, where
   `RouteHost(r) = r.host + "." + gate_domain` (exact byte compare; route `host` labels are unique in the store,
   `master/db/db.go:533-535`). The user ID must be in `allowed_users`, or in the members of a
   group whose ID is in `allowed_groups`. The `return` parameter is normalized (rule in the table above) before
   these checks; the order of the error checks is: rate limit (item 3), route key, `state`, route
   lookup/`public`, membership (`master/web/web.go:984-995`, `master/coord/gate.go:188-219`).
3. **Rate limit:** every request that reaches this point takes a token from the signed-in user's limit for
   read requests, a bucket of 60 refilled with one a second and shared with the other pages and API reads of
   that user (`limitUser(s.asks, …)`, `master/web/web.go:987-990`, `master/web/web.go:83-84`; see `02`),
   because each success is a signature. Without a token the answer is the HTML error page with **429**, title
   `Slow down` and the text `too many requests; wait a moment and try again` (`master/web/web.go:87`); no
   assertion is signed.
4. **Errors:** rendered as the HTML error page with **403** and these texts:
   - `routes are not set up` (no route key),
   - `missing state` (empty or > 128 bytes),
   - `no such protected route` (not found, inactive, past review, or `access == public`),
   - `you are not allowed to use this route`.
5. **Success:** an assertion is signed (§5) and the answer is 200, an HTML page with these headers
   (`master/web/web.go:996-1002`):

   ```
   Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; form-action https://<host>; frame-ancestors 'none'; base-uri 'none'
   Referrer-Policy: origin
   Cache-Control: no-store
   ```

   `Referrer-Policy: origin` (in place of the site-wide `no-referrer`) makes the browser's POST carry
   `Origin: https://<control_host>` (and a Referer of the origin alone) instead of `Origin: null`. A coordinator
   that sends `callback_origin` MUST serve this page so that browsers send that origin.

   The page contains (`master/web/templates/zp_post.html:5-17`):

   ```html
   <form id="zp-post" method="post" action="https://<host>/_zp/callback">
     <input type="hidden" name="assertion" value="<token>">
     <input type="hidden" name="state" value="<state>">
     <input type="hidden" name="return" value="<return>">
     ...
   </form>
   ```

6. **Posting by itself or after a click** (`zpFromRoute`, `master/web/web.go:1010-1022`). The coordinator
   decides from the request headers whether the browser came from the route or from the coordinator itself:
   - it did if `Sec-Fetch-Site` is absent, `same-origin` or `none`;
   - otherwise it did if the `Referer` parses as a URL with scheme `https`, no user info, and a host
     (`host[:port]` as written) equal to the `host` parameter, compared case-insensitively.

   If it did, the page links `zp.js`, which submits the form on `DOMContentLoaded`; a `<noscript>` Continue
   button is the fallback, and the title is `Signing you in`. If it didn't (a navigation started by another
   route's or another site's page), the page links **no script**, its title is `Sign in to <host>`, and the
   form shows `Sign in to <host> as <username>?`, `Only continue if you just opened <host> yourself.` and a
   submit button `Sign in to <host>` (`master/web/templates/zp_post.html:1-18`, `master/web/static/zp.js`).
   The assertion in the page is the same either way, so a click later than its 60 s lifetime gets
   `sign-in failed` at the callback (§5.4).

   The page links the script and style sheet under names that carry a hash of their content,
   `/static/zp.<12 hex>.js` and `/static/app.<12 hex>.css` (`master/web/static.go:17-69`; see `02`); the plain
   names are still served. The assertion is **never** placed in a URL. The browser posts it as
   `application/x-www-form-urlencoded`.

**Interop notes:**

- The usual flow posts without a click: the gate's 302 sends the route's origin as `Referer`, and after a
  fresh sign-in the browser comes back to `/zp/authorize` from the coordinator's own pages
  (`Sec-Fetch-Site: same-origin`). It takes a click when the browser sends `Sec-Fetch-Site: cross-site` or
  `same-site` and no matching `Referer`: a link from a route page served with `Referrer-Policy: no-referrer`
  once that route's session has expired, any gate that does not set `Referrer-Policy: origin` on its
  redirect, and a gate listening on a port other than 443 (its `Referer` host carries `:<port>`, which
  never equals `host`).
- A replacement gate MUST send `Referrer-Policy: origin` (or a policy that keeps the origin) on its redirect to
  `sign_in_url`, or every sign-in through it takes the extra click.

Note: the coordinator also signs assertions for `access == mesh` routes; it rejects only `public`. Midway
answers `mesh` routes with 403 before any redirect, so in practice this is unreachable.

---

## 5. Assertion (normative)

Source: `core/api/api.go:777-834`, `master/coord/gate.go:220-230`.

### 5.1 Payload

`Assertion` is JSON. The field order below is as Go marshals it.

| JSON | Type | Value set by coordinator |
|---|---|---|
| `aud` | string | the route host (`host` param) |
| `sub` | string | user ID |
| `name` | string | username. Midway forwards it upstream as `Midway-User`. |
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
  It kept its name through the rename (`core/api/api.go:793`).
- The signature covers the payload bytes exactly as transmitted.
- The route key is the coordinator's single, global `route-assert` Ed25519 key (`master/ca/ca.go:293`). It is
  **not** an sx1 suite key (06): the assertion format is unchanged from v0.5.12. Its public half is
  `assertion_key` in `GateConfig`.

### 5.3 Verification

`VerifyAssertion(key, token, aud, now)` (`core/api/api.go:806-830`). Any verifier MUST apply all of these:

1. Split at the first `.`. Base64url-decode both parts (raw, no padding).
2. Verify Ed25519 over the context plus the payload. The key MUST be 32 bytes.
3. JSON-decode. Unknown fields are ignored.
4. Require `aud == expected route host`.
5. Require all of:
   - `exp − iat ≤ 60 s`,
   - `now < exp`,
   - `now ≥ iat − 1 min` (one minute of clock-skew allowance).
6. Require non-empty `jti`, `nonce` and `sub`.

### 5.4 Midway callback

The callback is `POST /_zp/callback`, on `user` routes only (`midway/gate/gate.go:592-596`,
`midway/gate/session.go:186-257`). Midway reaches it only after the checks every request on the route gets
(§7: Host, lease, route rules readable, jail, rate and requests in flight, geo, canonical path); the path and
method allowlists and the cross-origin check (§7 step 10) do not apply to it: the form is posted by the
coordinator's page, which is another origin. Midway processes it as follows:

1. The request body is limited to 16 KiB and parsed as a form.
2. The `Origin` header MUST come from the coordinator's sign-in page (`callbackFromCoordinator`,
   `midway/gate/session.go:146-163`): with `callback_origin` set it MUST equal that origin (case-insensitive, a
   trailing `/` of `callback_origin` ignored), and nothing else is accepted, an absent `Origin` included; with
   no `callback_origin` (a coordinator whose page sends `Origin: null`) `null`, no `Origin`, or the scheme and
   host of `sign_in_url` pass. Otherwise 403 `sign-in must come from the coordinator's page`. A page of any
   other origin (another route's included) can't post an assertion it obtained to a route's callback.
3. The `state` form field MUST be non-empty, and one `__Host-zp_state` cookie MUST equal `<state>.<mac>` for
   this route (§4; constant-time compare). Every cookie the request carries under that name is tried and one
   match is enough, so a cookie planted under the same name can't hide the real one; the session cookie is read
   the same way (`midway/gate/session.go:45-70`, `midway/gate/session.go:206-221`). A cookie planted from
   elsewhere in the registrable domain (a nameless cookie older browsers send back under this name, or one set
   by another route) carries no MAC that verifies for this gate and route.
4. `VerifyAssertion(cfg.assertion_key, assertion, route.host, now)` must pass, and `nonce` must equal the
   `state` field.
5. `jti` must not be in the in-memory replay cache. Entries are kept until `exp + 1 min`.
6. Midway then sets a session cookie:
   - name `__Host-zp_session`, value HMAC-SHA256 with a per-process random key,
   - Secure, HttpOnly, SameSite=Lax, Path /,
   - expiry `min(session_max, now + 15 min)`, or `now + 15 min` if `session_max` is zero.
7. It clears the state cookie (`Max-Age=-1`) and redirects with 303 to the `return` form field if it is a safe
   same-origin path, else to `/` (`safeReturn`, `midway/gate/session.go:165-180`). Safe means all of: it starts
   with `/` but not `//`; it contains no `\` and no control byte (`< 0x20`, `0x7f`), neither raw nor after
   percent-decoding; its percent-decoded form does not start with `//`; and it parses as a URL with no scheme,
   host, user info or opaque part. This is stricter than the coordinator's normalization (§4), which does not
   look at percent-encoded bytes.

Midway logs each session it creates (`session created`: user name and ID, route, client address, `auth`,
expiry; no assertion, cookie or state value).

Errors:

| Status | Text | When |
|---|---|---|
| 405 | `method not allowed` | method other than POST |
| 400 | `bad request` | form parse failed |
| 403 | `sign-in must come from the coordinator's page` | `Origin` is not the coordinator's (step 2) |
| 403 | `sign-in state mismatch; start again` | no state cookie, empty `state` field, or no cookie carries the field's value with a valid MAC for this route |
| 403 | `sign-in failed` | assertion rejected (including one that expired while the confirm page of §4 waited for a click) |
| 403 | `sign-in failed (replayed)` | `jti` already used |

---

## 6. Constants

| Name | Value | Source |
|---|---|---|
| `GateLease` | 10 min | `master/coord/gate.go:26` |
| Lease age at which a poll is answered with a new lease | `GateLease / 2` = 5 min before `lease_expires` | `master/coord/gate.go:108` |
| Coordinator long-poll hold | 55 s (`api.DefaultLongPoll`) | `core/api/api.go:49`, `master/coord/gate.go:94` |
| Gate endpoint rate limit | 20, then one per 5 s, per node | `master/coord/limits.go:71` |
| Request body deadline / size (coordinator) | 15 s / 1 MiB | `master/coord/nodeapi.go:61`, `core/api/api.go:48` |
| `RouteSessionTTL` | 15 min | `master/coord/gate.go:29` |
| `MaxAssertionLifetime` | 60 s | `core/api/api.go:796` |
| Assertion context | `"subspace-zeropoint-assertion-v1\x00"` | `core/api/api.go:793` |
| `state` max length (coordinator) | 128 bytes | `master/coord/gate.go:193` |
| `/zp/authorize` per-user limit | 60, then one per second (shared with other reads) | `master/web/web.go:83-84` |
| Daemon fetch / poll / socket-call time | 20 s / 75 s / 85 s | `client/daemon/gate.go:16-23` |
| Daemon callers waiting for a change | 4 | `client/daemon/gate.go:27` |
| Daemon gate-socket connections at once | 8 | `client/daemon/socket.go:187` |
| Daemon default gate socket / group | `/var/run/subspace-gate.sock` / `midway` | `client/daemon/daemon.go:80-83` |
| Midway socket-call deadline | 30 s; 100 s when it names a version | `midway/cmd/midway/main.go:81-84` |
| Midway refresh | at most one call per 30 s on average, two saved up | `midway/cmd/midway/main.go:188`, `midway/gate/gate.go:381-407` |
| Lease left when midway stops naming its version | half of the lease; never names it if that half is under 3 min | `midway/gate/gate.go:211-238` |
| Midway default socket | `/var/run/subspace-gate.sock` | `midway/cmd/midway/main.go:44` |
| Body read / response write stall (`ReadIdle`, `WriteIdle`) | 60 s each | `midway/gate/exchange.go:30-35` |
| Slowest transfer (`MinRate`, `ProgressGrace`) | 2048 bytes per second of waiting on the client, after 60 s | `midway/gate/exchange.go:46-53` |
| Upstream header timeout (`UpstreamHeaderTimeout`) | 5 min (`--upstream-header-timeout`, at least 1 s) | `midway/gate/proxy.go:33` |
| Long waits (`LongWaitAfter`, `DefaultMaxLongWaitsPerSite`) | past 1 min, 64 per site | `midway/gate/waits.go:18`, `midway/gate/waits.go:23` |
| Connection caps | 4096 / 64 per client / 256 per site; HTTP listener a quarter | `midway/gate/conns.go:18-29` |
| WebSockets per site (`DefaultMaxUpgradesPerSite`) | 64 | `midway/gate/conns.go:28` |
| Certificates an upstream transport remembers (`maxAccepted`) | 64 | `midway/gate/proxy.go:57` |

## 7. Midway request handling (informative)

Source: `midway/gate/gate.go:441-685`, `midway/gate/limits.go`, `midway/gate/exchange.go`, `midway/gate/waits.go`,
`midway/gate/headers.go`, `midway/gate/session.go`, `midway/gate/proxy.go`, `midway/gate/upgrades.go`,
`midway/gate/conns.go`, `midway/gate/compress.go`.

A **site** below is an IPv4 /24 or an IPv6 /48; a **client** is an IPv4 address or an IPv6 /64. Everywhere
midway counts clients or sites (rate, jail, in-flight, connection caps, long waits, WebSockets), an IPv6
address in `2002::/16` (6to4) counts as the IPv4 address in its bits 16–47, and one in `64:ff9b::/96` (NAT64)
as the IPv4 address in its last 32 bits; IPv4-mapped addresses are unmapped and zones dropped first
(`embeddedIPv4`, `midway/gate/conns.go:136-157`, `midway/gate/limits.go:43-61`). The address midway reports
upstream (`Midway-Client-IP` etc.) is the accepted address itself, unmapped but not converted.

**Order of checks** for every HTTPS request (`ServeHTTP`, `midway/gate/gate.go:517-646`); HSTS
(`max-age=63072000`) is always sent:

1. **Host**: lowercased; it may carry a port only if it equals the HTTPS listener's port (from `--listen`,
   default 443); the name must be 1–253 bytes of `[a-z0-9.-]`. Anything else is 400 `bad host`.
   When the TLS connection carried a server name (SNI) and it is not the Host name (case-insensitive, trailing
   dots ignored), 421 `misdirected request` (`midway/gate/gate.go:527-537`): one route's certificate doesn't
   carry requests for another. A browser that reused a connection across names (a wildcard certificate)
   retries on a new connection, as HTTP/2 prescribes for 421. A connection without SNI is served by `Host`
   alone.
2. No config, or past `lease_expires`: 503 `gate configuration unavailable`.
3. Unknown host: the apex `gate_domain` returns `midway\n` (200, `midway/gate/gate.go:546-553`); any other host
   is 404. A route whose `host` is not one lowercase label directly under a valid `gate_domain` is unknown
   here (§2.2).
4. A route whose `rate` or `jail` can't be parsed: 503 `route misconfigured`.
5. Jail (403 `forbidden`), then the client's rate and its requests in flight on the route (429
   `too many requests`, and a strike of the rate kind).
6. `geo` or `deny_anonymizers` set: 403 `route rule data unavailable` (no data at fded081).
7. **Canonical path**: the request URL must have no `RawPath` and no opaque part; the path must start with `/`,
   be valid UTF-8 once decoded, contain none of the refused characters and equal its `path.Clean` form (a
   trailing `/` allowed). Otherwise 400 `bad request` and a strike. Refused are `;`, `\`, `%`, control
   characters (below U+0020, U+007F–U+009F, U+2028, U+2029) and the characters that Unicode normalization or a
   legacy code page turns into `.`, `/`, `\`, `%` or `;`: U+2024, U+2025, U+FE30, U+FE52, U+FF0E, U+2044,
   U+2215, U+29F8, U+FF0F, U+2216, U+29F5, U+29F9, U+FE68, U+FF3C, U+FE6A, U+FF05, U+FE54, U+FF1B
   (`midway/gate/gate.go:474-515`). Other non-ASCII text passes.
8. `POST /_zp/callback` on a `user` route: §5.4.
9. Path prefix or method not allowed: a strike, then 404 `not found`.
10. **Cross-origin** (`midway/gate/gate.go:602-609`, `midway/gate/headers.go:199-238`): on a route that is not
    `public` and has no `cross_origin`, a request with a method other than GET, HEAD or OPTIONS, or any request
    that asks for a WebSocket (`Upgrade` lists `websocket`), is refused with 403 `cross-origin request refused`
    unless `Sec-Fetch-Site` is `same-origin` or `none`, or `Sec-Fetch-Site` is absent and `Origin` is absent or
    equals the route's origin (`https://<host>`, with `:<port>` when the listener's port isn't 443; compared in
    lower case). Not a strike. A request with neither header (not a browser's page) passes.
11. Access: `public` passes; `user` needs a session (else §4: 401, link page or redirect); `mesh` and unknown
    modes get 403 `this route's access mode is not available`.
12. **Body limit**: a `Content-Length` above `body_limit` is 413 `request body too large` and a strike, before
    the upstream hears of the request. A body without a declared length is cut at the limit while it is
    forwarded, with the same answer and strike (`midway/gate/gate.go:623-631`, `midway/gate/proxy.go:238-245`).
13. **WebSockets per site**: after the request headers are cleaned (`Upgrade` survives only as a single
    `websocket`, below), a WebSocket request whose site already has 64 being served
    (`--max-websockets-per-site`, 0: no limit) gets 429 `too many open WebSockets`; not a strike. The count
    runs from before the upstream answers until the connection ends, on every access mode
    (`midway/gate/gate.go:633-644`, `midway/gate/upgrades.go:21-51`).

A request whose `Sec-Fetch-Site` is `cross-site` or `same-site` (sent by another page, another route's
included) is refused like any other but never counts as a strike (`midway/gate/gate.go:559-570`).

**Clients, rate and jail** (`midway/gate/limits.go:18-320`):

- Limits are kept per route (by route ID) and client, never across routes.
- An IPv6 client is also counted as its `/56` and its `/48`, with 4 and 16 times each allowance (rate, burst,
  requests in flight, strikes); a refusal or jail at any of the three applies. A 6to4 or NAT64 client is an
  IPv4 client (above).
- Default rate is 20/s with burst 40; a route's `N/unit` gives rate `N/unit` with burst `max(N, 1)`.
- One client may have `max(2 × burst, 16)` requests in flight on a route; more get 429. Streams and WebSockets
  hold a slot while open.
- Default jail is 30 strikes in 10 min, which jails the client key for 10 min; a route's `N/d` jails after `N`
  strikes within `d` (a sliding window), for `d`. Refusals for rate or requests in flight count as at most one
  strike per window.
- The rate, strike and jail tables each keep at most 100,000 keys, evicting the least recently used.

**Slow and stalled clients** (`midway/gate/exchange.go:19-53`, `midway/gate/exchange.go:118-130`,
`midway/gate/exchange.go:190-241`, `midway/gate/exchange.go:297-326`):

- Each read of a request body and each write of a response has 60 s (`ReadIdle`, `WriteIdle`). A body that
  stalls gets 408 `request timeout` (`midway/gate/proxy.go:249-251`); a client that stops reading is cut off.
- Over one body or one response, the time midway spends waiting on the client may not exceed 60 s plus 1 s for
  every 2048 bytes moved so far (`MinRate`, `ProgressGrace`); the deadline of each read or write is cut to what
  is left. Time spent waiting on the upstream is not counted. There is no limit on the whole exchange.
- On HTTP/2 no write deadline runs on a stream until midway first writes to it (on HTTP/2 a deadline resets the
  stream when it passes, written to or not, which used to cut long polls at 60 s).

**Waiting for the upstream's answer** (`midway/gate/proxy.go:24-33`, `midway/gate/waits.go:11-103`):

- An upstream may take up to 5 minutes (`--upstream-header-timeout`) to send its response headers; past that
  the request ends with 502 `upstream unavailable`. Once the headers are in, the upstream may stay quiet for as
  long as it likes.
- One minute after midway starts forwarding a request (`LongWaitAfter`), a request still without upstream
  headers takes one of its site's **long waits**; a site holds at most 64 (`--max-long-waits-per-site`, 0: no
  limit). When none is left the request is cancelled and answered 504 `upstream timeout` (and logged). The
  long wait is given back when the headers arrive or the request ends. With a header timeout of 1 minute or
  less, or no limit, there are no long waits.

**Proxying:**

- The upstream request's `Host` is always the route host (`<label>.<gate_domain>`), never the client's
  spelling (`midway/gate/proxy.go:220-222`).
- Midway strips client headers named `Forwarded`, `X-Real-IP`, `Forwarded-For`, `X-Forwarded`, `X-Client-IP`,
  `Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, `X-Cluster-Client-IP`, `Fastly-Client-IP`,
  `X-Originating-IP`, `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL`,
  `X-Rewrite-URL`, the headers an authenticating proxy uses to name the user (so an upstream configured to
  trust one can't be told the user by the client): `Remote-User`, `X-Remote-User`, `X-WebAuth-User`,
  `X-Auth-User`, `X-User`, `X-Username`, `X-Email`, `X-User-Email`, `X-Authenticated-User`,
  `X-Authenticated-Userid`, `X-Authenticated-Groups`, `X-Credential-Identifier`, `X-Userinfo`, `X-Id-Token`,
  `X-Access-Token`, `X-Preferred-Username`, `X-Goog-IAP-JWT-Assertion`, `X-MS-Token-AAD-Id-Token`,
  `X-MS-Token-AAD-Access-Token`, `X-Client-Cert`, `X-Client-Verify`, `X-Client-DN`, `X-ARR-ClientCert`; every
  header whose name starts with `X-Forwarded-`, `Midway-`, `Remote-`, `X-Remote-`, `X-WebAuth-`,
  `X-Auth-Request-`, `X-Authentik-`, `X-Pomerium-`, `X-Goog-Authenticated-User-`, `X-MS-Client-Principal`,
  `X-Amzn-OIDC-`, `CF-Access-`, `X-Consumer-`, `X-SSL-Client`, `SSL-Client` or `X-Client-Cert-`
  (case-insensitive); and every header whose name contains `_` (`midway/gate/headers.go:11-65`). Midway names
  the user only in `Midway-User`. **`Zeropoint-*` is no longer on the list:** a client-sent `Zeropoint-User`
  or `Zeropoint-Client-IP` reaches the upstream as the client wrote it.
- **Cookies** (`midway/gate/headers.go:67-120`): the `Cookie` header is forwarded byte for byte except for
  cookies in midway's namespace, which are cut out: a name that starts with `__Host-zp_` in any case, or a
  nameless cookie whose value starts so.
- **Upgrades** (`midway/gate/headers.go:122-147`): only a request whose single `Upgrade` header is `websocket`
  is forwarded as an upgrade. Any other loses `Upgrade`, `HTTP2-Settings` and the matching `Connection` tokens
  and is forwarded as a plain request.
- **Upgraded connections end with what admitted them** (`midway/gate/upgrades.go:14-146`,
  `midway/gate/exchange.go:170-188`): an open WebSocket is closed when the visitor's session expires, when the
  configuration's lease ends, and when a refresh removes its route or changes its ID, host, `access`,
  `cross_origin`, `paths`, `methods`, `geo`, `deny_anonymizers` or upstream transport (target, scheme,
  `target_fqdn`, for https the mesh root, or a newly revoked serial of a certificate the route's upstream
  connections were opened with, §3), or makes it unreadable. A change of `rate`, `jail`, `body_limit` or
  `review_at` alone doesn't close it, nor does the revocation of an unrelated certificate. Ordinary requests in
  progress are not cut short.
- It sets, from the accepted TCP connection and the route only: `Forwarded: for=<ip>;proto=https;host=<host>`
  (IPv6 written as `"[ip]"`), `X-Forwarded-For: <ip>`, `X-Forwarded-Host: <host>`, `X-Forwarded-Proto: https`,
  `Midway-Client-IP: <ip>`, and `Midway-User: <username>` for `user` routes
  (`midway/gate/headers.go:149-166`, `midway/gate/proxy.go:220-228`). These are set after the proxy's own
  hop-by-hop processing, so a client can't remove them with `Connection`.
- Upstream `Set-Cookie` headers lose any `Domain` attribute (host-only cookies), and upstream cookies in
  midway's namespace (as above, nameless ones included) are dropped (`midway/gate/headers.go:168-197`).
- Of an upstream's `Clear-Site-Data` only the directives `"cache"`, `"storage"`, `"executionContexts"`,
  `"clientHints"`, `"prefetchCache"` and `"prerenderCache"` are passed on (`"cookies"` and `"*"` would clear
  every route's cookies); informational (1xx) responses lose `Set-Cookie` and `Clear-Site-Data`
  (`midway/gate/headers.go:240-270`, `midway/gate/exchange.go:138-153`).
- **Compression** (`midway/gate/compress.go:15-95`): on a `public` route with `compress`, a final response with
  a status other than 204, 205, 206 and 304, no `Content-Encoding`, no `Content-Range`, no
  `Cache-Control: no-transform`, a known length of at least 1024 bytes or an unknown length, and a type of
  `text/*` (except `text/event-stream`), `application/json`, `application/javascript`, `application/xml`,
  `*+json` or `*+xml` gets `Vary: Accept-Encoding`, and is gzip-encoded for a client whose `Accept-Encoding`
  allows gzip. Then `Content-Length`, `Accept-Ranges` and digest headers are removed and a strong `ETag`
  becomes a weak one. Never on `user` or `mesh` routes.
- Upstream transport: 5 s dial timeout, 10 s TLS handshake timeout, response-header timeout as above (5 min
  by default), TLS ≥ 1.2, TLS session resumption; kept across refreshes (§3) (`midway/gate/proxy.go:112-147`).

**Errors and TLS:**

- An upstream failure (including the header timeout) gives 502 `upstream unavailable`; a request cut for want
  of a long wait gives 504 `upstream timeout` (`midway/gate/proxy.go:238-256`).
- TLS: ACME TLS-ALPN-01 per route host and for `gate_domain`, or a static certificate via `--tls-cert/--tls-key`.
  The names with a certificate follow the route table (a served route's name is requested when it appears and
  no longer renewed once it is gone), all names share one ACME account, and a ClientHello whose server name is
  not a host name is refused before any lookup (`midway/cmd/midway/main.go:221-234`,
  `midway/cmd/midway/main.go:290-363`).
- HTTPS listener: TLS ≥ 1.2, `h2` and `http/1.1`, 10 s header timeout, 2 min idle timeout, HTTP/2 write-byte
  timeout 60 s (`midway/cmd/midway/main.go:214`, `midway/cmd/midway/main.go:245-246`).
- **Connection caps** (`midway/gate/conns.go:31-50`, `midway/gate/conns.go:159-233`,
  `midway/cmd/midway/main.go:189-191,241-269`): the HTTPS listener holds at most `--max-conns` connections
  (default 4096), at most `--max-conns-per-ip` (64) per client and `--max-conns-per-site` (256) per site; the
  port 80 listener a quarter of `--max-conns` with the same per-client and per-site caps. The caps are applied
  before the TLS handshake. A connection over a client's or a site's cap is closed on arrival. When the
  listener is full, the longest-idle connection (no request yet, or between requests) of the client holding
  the most is closed to make room, else the longest-idle of anyone. When none is idle, the connection busy
  longest of the site holding the most is closed, provided that site holds more than its fair share (the cap
  divided by the number of sites, the newcomer's counted) and the newcomer's site, with the newcomer, would
  hold fewer than it; otherwise the new connection is closed. Clients behind one address (a NAT) share its 64.
- Port 80 (`--http-listen`, default `:80`): it redirects (301) to `https://<host><URI>` only for a valid Host
  (as in step 1) that is a route host or `gate_domain` and a canonical path (step 7); otherwise 400 or 404. It
  has a 5 s header timeout, 10 s read and write timeouts, 30 s idle timeout and a 16 KiB header limit
  (`midway/cmd/midway/main.go:252-267`, `midway/gate/gate.go:648-667`).

**Command line:** `midway serve [--socket PATH] [--listen :443] [--http-listen :80] [--data /var/lib/midway]
[--acme-directory URL] [--tls-cert FILE --tls-key FILE] [--refresh 30s] [--max-conns 4096] [--max-conns-per-ip 64]
[--max-conns-per-site 256] [--max-websockets-per-site 64] [--upstream-header-timeout 5m]
[--max-long-waits-per-site 64]`, `midway routes [--socket PATH]`, `midway version` (prints `midway <version>`)
(`midway/cmd/midway/main.go:46-198`). `serve` refuses an `--upstream-header-timeout` under 1 s. `--refresh`
is how often routes are fetched **at most** (§3, Refresh), and `midway routes` prints, after the table, one
line `not served: "<host>": <reason>` for every route this version won't serve
(`midway/cmd/midway/main.go:157-177`, `midway/gate/gate.go:307-338`). Errors are printed as `midway: <err>`.

## 8. Docs vs. code

- docs/spec.md §0–§3e and §5 still call the gate `zeropoint` and the coordinator `hyperspace`, and §3e says the
  gate strips `Zeropoint-*` and sets `Zeropoint-Client-IP`; the code is `midway` and sets and strips
  `Midway-*` (§7). docs/deploy-next.md ("Not in the prototype yet") says "zeropoint is not yet midway"; at
  fded081 the gate is `midway` and deploy-next installs it (`deploy/next/install-midway.sh`). The contract
  follows the code.
- spec §3e `mesh` access: fded081 midway fails `mesh` routes closed with 403. There is no local-daemon
  device assertion, and the client daemon has no loopback assertion endpoint.
- spec §3e "persisted `jti` replay cache": the cache is in memory only. Sessions are also lost on restart,
  because the HMAC key is per process.
- spec §3e "coordinator down: … `user` routes keep existing sessions until their TTL": midway refuses
  everything, existing sessions included, once `lease_expires` passes (10 min after the last configuration it
  received), and closes open WebSockets then.
- spec §3e "talks to the coordinator over mTLS with its host's node identity cert": midway never connects to
  the coordinator. It goes through the daemon's gate socket (§3).
- spec §5 lists `zeropoint status`, `zeropoint jail list|release <ip>` and `zeropoint data status`. midway has
  only `serve`, `routes` and `version` (§7).
- The spec's notes on sign-in (§3e access modes, link page, `/zp/authorize` click) and on the gate's limits
  (header wait, long waits, WebSockets per site, busy-connection eviction, revocation scoping, 6to4/NAT64)
  agree with the code.

## 9. Compatibility

v0.6.0-next has **no compatibility with v0.5.x**. For the gate that means:

- A gate host needs a v0.6.0-next `subspace` daemon enrolled in the new network: a v0.5.x daemon can't enroll
  with or sync from a `master` (it pins an Ed25519 coordinator key where `master` has a 2727-byte sx1 key,
  expects the TLS name `hyperspace.<mesh_domain>` instead of `master.<mesh_domain>`, and sends a 1184-byte
  ML-KEM-768 static key where 1701-byte sx1 KEM keys are required; 03, 06).
- The daemon's gate socket defaults to group `midway`: a `zeropoint` user (group `zeropoint`) can't open it
  unless the daemon is started with `-gate-group zeropoint`.
- Upstreams that trust `Zeropoint-User` or `Zeropoint-Client-IP` MUST switch to `Midway-User` and
  `Midway-Client-IP`: midway doesn't set the old names, and no longer strips them, so an upstream still
  reading them takes the client's word.

What did not change, so the code paths for it are still live: the gate socket protocol and `GateConfig`,
`GateConfigRequest` and assertion formats are those of v0.5.12. The fallbacks in them remain and a replacement
MUST keep them working: the coordinator answers a request without `known_version` and `lease_expires` at once;
the daemon answers a `gate` without `known_version` at once; midway, given no `callback_origin`, accepts
`Origin: null`, no `Origin` or the origin of `sign_in_url` (§5.4); a gate that sends no `Referer` simply costs
its users a click at `/zp/authorize` (§4).

Other behavior a peer may notice:

- **State cookie:** a sign-in started before a midway restart or upgrade fails with `sign-in state mismatch`
  (the key is per process, as for sessions); starting again works.
- **421:** a client that sends requests for several route names over one connection (HTTP/2 connection reuse
  under a wildcard certificate) gets 421 for the names other than the SNI one; browsers retry on a new
  connection. Non-browser clients that don't must open one connection per name.
- **Host header:** midway refuses (400) requests whose `Host` carries a port other than its listener's, and
  always sends the route host upstream; upstreams that relied on seeing another `Host` (e.g. with a port) see
  the plain route name.

## 10. Open questions

- `GateRoute.extra` is defined but never populated. Its intended keys are unknown.
- (Resolved) Route host matching in `/zp/authorize` is case-sensitive, while midway lowercases incoming `Host`.
  This cannot disagree at fded081: route labels pass `validate.Label` (lowercase letters, digits, inner
  hyphens only, `core/model/model.go:677`, `core/validate/validate.go:45-63`) and `gate_domain` passes
  `validate.Domain` (every label lowercase, `core/validate/validate.go:84-101`). A coordinator MUST keep both
  lowercase.
- `midway/doc.go` describes midway as "the inbound reverse proxy and exit node of the new design", but at
  fded081 exit nodes are implemented in the client daemon (05 §12, 13), and nothing in `midway/` forwards
  internet traffic. Whether the exit role will move into midway is not pinned down.
