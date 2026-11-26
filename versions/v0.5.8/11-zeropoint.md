<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 11. zeropoint contracts: gate config, assertions, `/zp/authorize`, daemon `gate` call

Release: **v0.5.8** (snapshot `f90ed2f`). Citations are `path:LINE` relative to the snapshot root.

`zeropoint` is the inbound gate. It is a fourth binary that runs next to a `subspace` daemon enrolled in a **gate
tranche**. This document specifies only what the **coordinator** and the **client** must provide so that the
real v0.5.8 zeropoint works. Zeropoint's own behavior is described where it constrains the other two (marked
informative where it does not).

**Changed in v0.5.8** (v0.5.7 changed no zeropoint code; v0.5.8 changes a lot of it, and the three contracts
around it):

- **Gate config is a long-poll.** `POST /api/v1/node/gate` takes a body `GateConfigRequest{known_version,
  lease_expires}`; with both set the coordinator holds the call and answers **204** when nothing changed
  (§2, §2.3). `GateConfig.version` is now a **digest**: compare it for equality only (§2.1).
- **The daemon's `gate` socket call** takes `known_version`, may hold the call for up to about 80 s, and can
  answer `{"unchanged":true}` (§3).
- **Routes gain `cross_origin` and `compress`** (§2.2). The coordinator leaves out routes whose stored rate, jail
  or methods don't parse (§2.2).
- **zeropoint** (§7): limits per route **and** client, counted at IPv6 /64, /56 and /48; an in-flight cap; jail
  per route; `Sec-Fetch-Site` keeps cross-site requests from causing strikes; user routes refuse other origins'
  writes and WebSocket upgrades; unparseable rate or jail closes the route (503) instead of falling back to the
  default; more request headers stripped; stricter path characters; 413 before the upstream sees an oversize
  body; read and write stall timeouts; WebSockets end with the session, the route or the lease; upstream
  connections kept across refreshes; optional gzip on public routes; certificates follow the route table;
  `zeropoint routes` says which routes it won't serve and why.
- `/zp/authorize` counts against the signed-in user's request budget and can answer **429** (§4).

*(Informative.)* Upstream's gate host kept its v0.5.6 zeropoint binary through the v0.5.7 rollout; how mixed
gate hosts behave is in §9.

Related documents:

- Routes as policy objects, and how the target's packet filter admits the gate node on routed ports:
  `04-netmap-and-policy.md`.
- The route-assertion key, the mesh root and revoked certificate serials: `01-pki.md`, `04-netmap-and-policy.md`.
- Web sessions and sign-in (`/?next=`): `02-enrollment-and-web.md`.
- Daemon socket framing, authorization and caller limits: `12-local-interfaces.md`.
- `hyperspace route add|edit|list` and `hyperspace status` (`-cross-origin`, `-compress`, "NOT SERVED"):
  `12-local-interfaces.md`.

---

## 1. Data flow overview (informative)

```
zeropoint ──unix socket {"cmd":"gate"[,"known_version":N]}──▶ subspace daemon
          (/var/run/subspace-gate.sock)                        │
                     mTLS POST /api/v1/node/gate {known_version,lease_expires} (long-poll)
                                                               ▼
                                                           hyperspace
browser ──▶ zeropoint (route, no session) ──302──▶ https://<control_host>/zp/authorize?host&return&state
        ──(sign-in)──▶ auto-POST form ──▶ https://<route host>/_zp/callback ──303──▶ <return>
zeropoint ──plain TCP (http) or TLS (https) via the mesh (WireGuard)──▶ <target mesh IP>:<port>
```

---

## 2. `POST /api/v1/node/gate`

Source: `server/coord/gate.go:50-184`, `server/coord/nodeapi.go:42`.

- **Method:** `POST`. There is no GET handler, and a GET returns 405 from the Go mux.
  Note: the path constant is named `PathGateConfig` (`core/api/api.go:631-632`).
- **Authentication:** node mTLS (`nodeAuth`). A v0.5.8 daemon reaches the coordinator under its mesh TLS name
  and trusts only the pinned mesh root (03), so the gate configuration — and with it `assertion_key` and
  `mesh_root` — is bound to the mesh root.
- **Request body (changed in v0.5.8):** `GateConfigRequest` (§2.3), read with the node API's body rules (at most
  1 MiB, 15 s to arrive; 03). An empty or whitespace-only body is a request without a version, which is what
  daemons up to v0.5.7 send in effect (they send `{}`, as v0.5.8 does for a plain fetch). A non-empty body that is
  not JSON for the struct is **400** `{"error":"malformed request"}` (`server/coord/gate.go:77-85`). Up to v0.5.7
  the body was ignored.
- **Rate limit (since v0.5.7, unchanged):** per calling node, 20 calls at once, then one more every 5 s
  (`limitGateConfig`, `server/coord/limits.go:35`, `server/coord/limits.go:63`;
  `server/coord/nodeapi.go:42`, `server/coord/nodeapi.go:151-157`; 03 §3.1). A call past the budget is answered
  **429** with header `Retry-After: <n>` (whole seconds until the next token, rounded up) and
  `{"error":"too many requests; try again in <n>s"}`, before every other check below. Every call counts, whatever
  its outcome and whatever the caller's tranche: any enrolled node can call the endpoint. The buckets are in
  memory and start full again after a coordinator restart. A long-poll is one call however long it is held.
- **Who may fetch:** the caller MUST meet all of these:
  - strict identity (else 409),
  - in a tranche with `gate = true`,
  - `Active` (not quarantined, disabled or key-expired; see `04`).

  Otherwise the coordinator returns 403.

Note: a tranche created with `gate` is always `exposed` (`server/coord/coord.go:294`).

| Status | Body |
|---|---|
| 200 | `GateConfig` |
| 204 | no body (**new in v0.5.8**): a long-poll (§2.3) reached its deadline with nothing to send |
| 400 | `{"error":"malformed request"}` (**new in v0.5.8**): a non-empty body that is not a `GateConfigRequest` |
| 401 | node auth errors |
| 403 | `{"error":"only active nodes in a gate tranche get route configuration"}` |
| 409 | `{"error":"node identity changed; renew first"}` |
| 421 | only with `hyperspace serve -node-api-mesh-only`, for a request not made under the mesh TLS name (03 §2.1) |
| 429 | `{"error":"too many requests; try again in <n>s"}`, with `Retry-After: <n>`: the calling node's budget of gate calls is used up |
| 429 | `{"error":"replaced by a newer poll from this node"}`, with `Retry-After: 1` (**new in v0.5.8**): a held long-poll was ended because the same node started another (§2.3) |
| 503 | `{"error":"route assertion key not ready"}`: no route-assertion key (`EnsureRouteKey` runs at startup, `server/cmd/hyperspace/main.go:303`) |

Checks run in this order: node authentication (401), the rate limit (429), strict identity (409), route key
present (503), body (400), gate tranche and `Active` (403) (`server/coord/nodeapi.go:42`,
`server/coord/gate.go:67-104`). The 403 check is repeated each time a held poll wakes, so a node that stops being
an active gate node while it waits gets the 403 then. *(Informative.)* In v0.5.8 the configuration is built from
the coordinator's shared decoded view of the store (`c.mesh()`), not from a store transaction per call
(`server/coord/gate.go:137-184`).

### 2.1 `GateConfig` (`core/api/api.go:674-692`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `version` | uint64 | number, up to 2^64 − 1 | **changed in v0.5.8:** a digest of the configuration apart from its times; never 0. Compare for equality only. |
| `issued` | time | RFC 3339 nanoseconds, UTC | when issued |
| `lease_expires` | time | RFC 3339 nanoseconds, UTC | `issued + GateLease` (10 min, `server/coord/gate.go:26`). Zeropoint refuses **everything** after this. |
| `gate_domain` | string | | `gate_domain` deployment variable |
| `sign_in_url` | string | | `https://<control_host>/zp/authorize` |
| `assertion_key` | bytes | standard base64 (32-byte raw Ed25519 public key) | route-assertion public key |
| `mesh_root` | bytes | standard base64 of DER | mesh root CA certificate |
| `routes` | array of GateRoute | never `null`; `[]` when empty | routes this node serves |
| `revoked_serials` | array of string | omitempty (**new in v0.3.0**) | hex serials (lowercase, no leading zeros, Go `big.Int.Text(16)`) of mesh certificates upstreams must not present; the same list as the network map's (`revokedSerials`, `server/coord/netmap.go:412-447`; see 04) |

**`version` (changed in v0.5.8;** `server/coord/gate.go:175-182`**).** The v0.5.8 coordinator computes it as
follows: it marshals the `GateConfig` with `version` 0 and `issued` and `lease_expires` set to the zero time, takes
SHA-256 of that JSON, reads the first 8 bytes as a big-endian uint64, and uses 1 if that is 0. The same
configuration therefore has the same version on every build and in every coordinator process; another
configuration has another one. Up to v0.5.7 `version` was the coordinator's map version (store sequence plus
dynamic version, 03 §5.5), which grew with every store commit, and zeropoint used it only for display.

- A coordinator MUST send a non-zero `version` that differs whenever anything in the configuration other than
  `issued` and `lease_expires` differs. It SHOULD be stable across restarts (a version that changes on restart
  only costs each gate one full answer). Reproducing upstream's digest is not required: nothing but the
  coordinator that issued a version compares against it.
- **Clients MUST carry `version` as an unsigned 64-bit integer** and return it byte-exact (§3). Digests are spread
  over the whole range, so a decoder that reads JSON numbers as IEEE doubles (JavaScript, many JSON libraries'
  defaults) rounds most of them. A rounded value never equals the coordinator's, so every long-poll is answered at
  once: nothing breaks, but the long-poll never waits.

`revoked_serials` lists, sorted and without duplicates, the unexpired node certificates (superseded ones
included) and service certificates of each node that is not `Active`, each node's revoked certificates, and the
unexpired certificates of retired (deleted, renamed, transferred, demoted) nodes. The coordinator MUST send it;
zeropoint MUST treat an absent list as empty (`api.NewRevokedSet`, which lowercases each entry,
`core/api/api.go:694-709`). The list now also takes part in the version digest and in whether zeropoint keeps a
route's upstream connections (§7.6).

### 2.2 `GateRoute` (`core/api/api.go:651-672`)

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
| `rate` | string | omitempty | `N/s`, `N/m` or `N/h`; absent means zeropoint's default (§7.2) |
| `jail` | string | omitempty | `N/<Go duration>`; absent means zeropoint's default (§7.2) |
| `geo` | string | omitempty | country rule (non-empty means fail closed in v0.5.8) |
| `deny_anonymizers` | bool | omitempty | if true, fail closed in v0.5.8 |
| `review_at` | time | RFC 3339 nanoseconds | review date |
| `cross_origin` | bool | omitempty (**new in v0.5.8**) | on `user` and `mesh` routes: let other origins' pages send state-changing requests and WebSocket upgrades (§7.4). Ignored on `public` routes. |
| `compress` | bool | omitempty (**new in v0.5.8**) | gzip compressible responses (§7.7). The coordinator sends it only for `public` routes. |
| `extra` | map | omitempty | never set by v0.5.8 |

**Route selection** (`server/coord/gate.go:149-174`). A route is included if all of these hold, in store order
(ascending route ID):

- `status == "active"`,
- `now < review_at`,
- its gate is this node (`gate_node_id == caller`) **or** this node's tranche (`gate_tranche_id == caller.tranche`),
- **new in v0.5.8:** its stored rules check (`Route.CheckRules`, `core/model/model.go:708-763`): `rate` is empty
  or `N/s`, `N/m`, `N/h` with `N` made of digits and at most one dot and above 0; `jail` is empty or `N/D` with
  `N` a positive decimal integer (digits only) and `D` a Go duration above 0; every method is one of `GET`, `HEAD`,
  `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` in any letter case,
- the target node exists and is `Active`.

Routes whose target is inactive are silently omitted, so they fail closed. A route whose rules don't check is
omitted too: since v0.5.8 the store refuses such rules when a route is added, edited or enabled, so only a route
stored by an earlier coordinator can have them, and `hyperspace status` and `route list` show it as NOT SERVED
(12). Up to v0.5.7 such a route was sent and zeropoint fell back to its default rate or jail for it.

`compress` is sent as `stored compress AND access == "public"` (`server/coord/gate.go:171-173`); since v0.5.8
the store also refuses `compress` on a route that is not public (`compress is for public routes only: …`).
`cross_origin` is sent as stored, for every access mode.

Example:

```json
{"version":13894622107713651017,"issued":"2026-11-27T09:00:00.123456789Z","lease_expires":"2026-11-27T09:10:00.123456789Z",
 "gate_domain":"gate.example.net","sign_in_url":"https://control.example.net/zp/authorize",
 "assertion_key":"q1b7...32 bytes...=","mesh_root":"MIIB...DER...",
 "routes":[{"id":"r_01","host":"calendar.gate.example.net","target_fqdn":"cal.cloud.mesh.example.net",
   "target_ip":"10.97.0.7","target_port":8443,"upstream_scheme":"https","access":"user",
   "paths":["/"],"review_at":"2027-05-01T00:00:00Z"},
  {"id":"r_02","host":"mcp.gate.example.net","target_fqdn":"tools.cloud.mesh.example.net",
   "target_ip":"10.97.0.9","target_port":8080,"upstream_scheme":"http","access":"public",
   "paths":["/mcp"],"methods":["GET","POST"],"rate":"10/s","review_at":"2027-05-01T00:00:00Z","compress":true}],
 "revoked_serials":["1f3a9c0e5d"]}
```

### 2.3 Long-poll (new in v0.5.8, normative)

**Request: `GateConfigRequest`** (`core/api/api.go:634-649`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `known_version` | uint64 | omitempty | `version` of the configuration the caller holds |
| `lease_expires` | time | omitzero, RFC 3339 | `lease_expires` of that same configuration |

The request is a long-poll only when **both** are set; otherwise the coordinator answers at once with the
configuration, as every coordinator did before v0.5.8. The caller names the lease it holds because the
coordinator cannot know which of its answers arrived; the coordinator keeps no per-gate state, so a restart
changes nothing (`server/coord/gate.go:53-66`).

Coordinator behavior for a long-poll (`server/coord/gate.go:86-135`):

1. It takes the node's single poll slot: one held poll per gate node; a newer poll from the same node ends the
   older one with **429** `replaced by a newer poll from this node` and `Retry-After: 1`.
2. It builds the configuration (403 if the node is no longer an active gate node) and answers **200** with it at
   once when any of these holds:
   - `version != known_version`;
   - `now ≥ lease_expires − GateLease/2` (the named lease is half over, or past);
   - the named `lease_expires` is later than the lease a configuration built now would get (a lease this
     coordinator did not give).
3. Otherwise it waits until the earliest of: a store commit, the moment a route's review date or a node's keys
   run out, `lease_expires − GateLease/2` (at least 100 ms ahead), the poll deadline, or the caller leaving. On
   anything but the deadline it goes back to step 2.
4. At the deadline (`LongPoll`, 55 s, `api.DefaultLongPoll`, `core/api/api.go:48`) it answers **204** with no
   body.

A 204 does not renew anything: the lease is renewed only by a 200 with a configuration. Because of the half-lease
rule a gate that keeps polling gets a full configuration, with a fresh lease, at least once per `GateLease/2`
(5 min).

A coordinator implementation MAY answer every request at once (that is what v0.5.7 does); it MUST NOT answer 204
to a request that does not name both fields, and it MUST answer with a full configuration once the named lease is
half over.

---

## 3. Client daemon `gate` socket call (normative for the client)

The client daemon MUST implement the socket command `gate`, so that zeropoint never holds the node key
(`client/daemon/socket.go:280-281`, `client/daemon/gate.go:48-144`).

**Sockets.** Since v0.3.0 the daemon answers `gate` on two Unix stream sockets (`client/daemon/daemon.go:60-82`,
`client/daemon/daemon.go:187-249`, `client/daemon/socket.go:80-95`, `client/daemon/socket.go:138-145`):

| Socket | Default path | Daemon flag | Access | Commands |
|---|---|---|---|---|
| gate socket | `/var/run/subspace-gate.sock` | `-gate-socket PATH` (empty disables it) | owner root; group `-gate-group` (default `zeropoint`) with mode 0660 if that group exists and the chown succeeds, else mode 0600 | `gate` only; any other `cmd` gets `{"status":{…},"error":"this socket only answers gate"}`. No peer-credential check. |
| CLI socket | `/var/run/subspace.sock` | `-socket PATH` | group `subspace` (Linux) / `admin` (macOS), see 12 §12.2.1 | all commands; `gate` is allowed for every caller that can connect |

- v0.5.8 zeropoint uses the **gate socket** by default (`zeropoint/cmd/zeropoint/main.go:41-44`,
  `zeropoint/cmd/zeropoint/main.go:148`, `zeropoint/cmd/zeropoint/main.go:181`). A replacement client MUST serve
  `gate` on the gate socket at its default path (unless disabled by flag), and MUST keep serving it on the CLI
  socket too, for zeropoint instances started with `--socket /var/run/subspace.sock`.
- If the gate socket cannot be created, the daemon logs `gate socket unavailable` and runs without it.
- The daemon removes any existing file at each path before listening, so the sockets are recreated on every
  start and after a self re-exec (`reexec`, 12 §12.2.4).
- **Caller limits (new in v0.5.8;** `client/daemon/socket.go:148-236`**; 12).** The gate socket serves at most
  **8** connections at a time, apart from the CLI socket's own root and group budgets; one more is answered
  `{"status":{…},"error":"the daemon is answering too many callers; try again in a moment"}` and closed. A
  request may be at most 64 KiB and has 10 s to arrive.

**Exchange.** Zeropoint writes one JSON object, the daemon replies with one JSON object (newline-terminated by
`json.Encoder`), and the connection is then closed.

**Request**, as v0.5.8 zeropoint sends it (`zeropoint/cmd/zeropoint/main.go:95-98`,
`zeropoint/cmd/zeropoint/main.go:124`):

```json
{"cmd":"gate"}
{"cmd":"gate","known_version":13894622107713651017}
```

`known_version` (**new in v0.5.8**, uint64, omitempty; `client/daemon/socket.go:30-35`) is the version of the
configuration zeropoint holds. Zeropoint sends it only during the first half of the lease of the configuration it
holds, measured from when that configuration arrived by its own clock, and only if that half is at least
`holdRoom` = 3 min long (`zeropoint/gate/gate.go:170-197`); otherwise it asks for the whole configuration.

**Response.** The daemon's generic `Response` object (`client/daemon/socket.go:38-52`):

- `status` is always present but, for `gate`, is the Go zero `Status` (the daemon does not fill it for this op;
  12 §12.2.4); zeropoint ignores it.
- On success: `"gate": <GateConfig>`.
- **New in v0.5.8:** `"unchanged": true` (bool, omitempty) and no `gate`: the call named `known_version`, and
  the configuration is still that one.
- On failure: `"error": "<text>"` and no `gate`.

```json
{"status":{...},"gate":{"version":13894622107713651017,"issued":"...","lease_expires":"...", ... }}
{"status":{...},"unchanged":true}
{"status":{...},"error":"the tunnel is down (subspace up)"}
{"status":{...},"error":"coordinator: only active nodes in a gate tranche get route configuration (HTTP 403)"}
{"status":{...},"error":"coordinator: too many requests; try again in 4s (HTTP 429)"}
```

Zeropoint reads only `gate`, `unchanged` and `error` (`zeropoint/cmd/zeropoint/main.go:100-143`), in this order:

- a non-empty `error` is a failure;
- a non-null `gate` is the new configuration;
- `unchanged: true` keeps the configuration it has, **without** extending its lease. If zeropoint had not named a
  version, `unchanged` is a failure (`the source answered "unchanged" to a request for the whole configuration`,
  `zeropoint/gate/gate.go:148-168`);
- anything else is a failure (`daemon returned no gate configuration`);
- a connect failure is reported as `subspace daemon socket <path>: <err> (is zeropoint's user in the zeropoint
  group?)`.

Zeropoint's deadline for the whole exchange is 30 s for a call without `known_version` and 100 s with one
(`promptCall`, `heldCall`, `zeropoint/cmd/zeropoint/main.go:81-84`, `zeropoint/cmd/zeropoint/main.go:119-123`).

**Daemon obligations** (`client/daemon/gate.go:62-144`):

1. **Without `known_version`** (or 0): call `POST /api/v1/node/gate` with the node certificate and body `{}`,
   20 s timeout (`gateFetchWait`), and return the configuration at once. Remember it as the configuration
   *handed out*.
2. **With `known_version`** equal to the `version` of the configuration this daemon handed out last, the daemon
   MAY hold the call: v0.5.8 long-polls the coordinator (§2.3) with `known_version` and `lease_expires` of the
   configuration it handed out (not of anything zeropoint said), with a 75 s timeout (`gatePollWait` = long-poll
   55 s + 20 s). Every caller waiting on the same configuration shares one coordinator poll. When the poll ends:
   a 200 is returned to every waiter as `gate` (and becomes the configuration handed out); a 204 is returned as
   `unchanged: true`; an error is returned as `error`. A waiter that has waited 80 s without an answer gets
   `unchanged: true`; the daemon allows a held call 85 s on the socket (`gateCallWait`).
3. With `known_version` that does not match what the daemon handed out last, with nothing handed out yet (for
   example after a daemon restart), or with 4 callers already waiting (`maxGateWaiters`), the daemon fetches as
   in step 1 instead. A daemon MAY always do that: zeropoint takes a configuration as an answer to any call.
4. Return the decoded `GateConfig` unchanged. Every field in §2.1 and §2.2, `revoked_serials`, `cross_origin`,
   `compress` and the full 64-bit `version` included, must survive the round trip.
5. On non-200 responses, return the error text as `coordinator: <error> (HTTP <code>)`
   (`client/control/control.go:147`, `client/control/control.go:436-462`). On 409 the v0.5.8 daemon renews its
   node certificate and asks once more; on 401 it asks once more only if another certificate is in use by then
   (`client/daemon/sync.go:469-492`). It does not read `Retry-After` and has no earlier configuration to fall back
   on.
6. With no tunnel session, return `the tunnel is down (subspace up)`. On `logout` the daemon forgets the
   configuration it handed out (`client/daemon/daemon.go:1182-1184`).
7. The daemon does **not** itself check that it is in a gate tranche; the coordinator enforces that.

**Other client obligations to zeropoint:**

- Keep the tunnel up and the gate node's map current. Zeropoint reaches targets by dialing
  `target_ip:target_port` with ordinary sockets (5 s dial timeout), so the OS must route mesh addresses through
  the subspace interface.
- On the **target** node, admit the gate node on routed ports (see `04`).
- Give the zeropoint service user access to the gate socket: create the `zeropoint` group (or whatever
  `-gate-group` names) and put the user in it. It does not need the CLI group `subspace`.
- For `upstream_scheme = https`, the target serves a mesh **service certificate** (see `01`, `03`
  `/api/v1/node/service-cert`). Zeropoint verifies it as follows (`zeropoint/gate/proxy.go:105-129`):
  - the chain must verify to `mesh_root` (default `x509.Verify` options: ServerAuth EKU, current time), with the
    other presented certificates as intermediates,
  - **new in v0.3.0:** the leaf's serial MUST NOT be in `revoked_serials` (`upstream certificate is revoked`),
  - one of the leaf's DNS SANs must equal `target_fqdn` or end with `"." + target_fqdn`.

  **Changed in v0.5.8:** the check runs on every connection, also when a TLS session is resumed
  (`VerifyConnection`; `zeropoint/gate/proxy.go:78-103`), where it checks the remembered certificate chain.

**Refresh (informative;** `zeropoint/gate/gate.go:313-365`**).** Zeropoint fetches once before it listens, then
runs a refresh loop paced at **one fetch per `--refresh` on average** (default 30 s), with up to 2 saved: a call
that was held for an interval or more has earned its successor, so after a held answer the next call follows at
once. On failure it keeps the cached config until `lease_expires`. With no config, or after the lease, it answers
503 `gate configuration unavailable` (`zeropoint/gate/gate.go:485-492`). Up to v0.5.7 it fetched the whole
configuration once per `--refresh`, changed or not.

**Load on the coordinator (informative).** With a v0.5.8 daemon and coordinator, an idle gate costs about one
coordinator call per 55 s, plus a full configuration every 5 min; a route change reaches zeropoint when it is
committed. With a v0.5.7 daemon or coordinator every call is answered at once, and the pacing keeps zeropoint at
one call per `--refresh`. Everything that asks one daemon shares that node's budget of §2 (20 at once, one per
5 s): several zeropoint processes, `zeropoint routes` runs (one prompt call each), and any other caller of the
`gate` command. A refused fetch is a failed refresh like any other: zeropoint logs `config refresh failed;
serving from cache until the lease ends` and tries again; it needs one full configuration in every 10 minutes
(`GateLease`). A coordinator that limits this call MUST leave a gate node able to fetch a config well within every
`GateLease`.

---

## 4. `GET /zp/authorize` (coordinator web)

Source: `server/web/web.go:854-880`, `server/coord/gate.go:186-231`.

Zeropoint redirects a top-level navigation that has no session to `sign_in_url` with **302**
(`startSignIn`, `zeropoint/gate/session.go:76-89`):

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
| `return` | path to return to on the route. If it does not start with `/`, starts with `//`, or contains a control byte (`< 0x20`, `0x7f`) or `\`, it is replaced by `/` (`plainPath`, `server/web/web.go:224-234`). |

**Coordinator behavior:**

1. **No web session:** 303 to `/?next=` + url.QueryEscape(request URI). `/zp/authorize` is one of the pages
   sign-in may return to (`server/web/web.go:203-222`); see `02`.
2. **Per-user budget (new in v0.5.8;** `server/web/web.go:868-871`**):** each call takes a token from the
   signed-in user's budget for calls that commit nothing (60 at once, then one per second, shared with the other
   such web calls; 02). Past it the coordinator renders the error page with **429**, title `Slow down` and text
   `too many requests; wait a moment and try again`.
3. **Route check:** look up an active route with `RouteHost(r) == host` and `now < review_at`, where
   `RouteHost(r) = r.host + "." + gate_domain` (exact byte compare; route `host` labels are unique in the store,
   `server/db/db.go:527-529`). The user ID must be in `allowed_users`, or in the members of a
   group whose ID is in `allowed_groups`. The `return` parameter is normalized (rule in the table above) before
   these checks; the order of the error checks is: route key, `state`, route lookup/`public`, membership
   (`server/coord/gate.go:188-219`). The lookup reads the store and does not apply `CheckRules` (§2.2), so a user
   may get an assertion for a route the gate configuration leaves out; zeropoint then has no such route (404).
4. **Errors:** rendered as the HTML error page with **403** and these texts:
   - `routes are not set up` (no route key),
   - `missing state` (empty or > 128 bytes),
   - `no such protected route` (not found, inactive, past review, or `access == public`),
   - `you are not allowed to use this route`.
5. **Success:** 200, with an HTML page whose CSP is:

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

   The page's script submits the form on `DOMContentLoaded`. A `<noscript>` Continue button is the fallback
   (`server/web/templates/zp_post.html`, `server/web/static/zp.js`). **Changed in v0.5.8:** the script and style
   sheet are linked under content-hashed names (`/static/zp.<12 hex>.js`, `/static/app.<12 hex>.css`) and cached;
   nothing outside the coordinator depends on the names. The assertion is **never** placed in a URL. The browser
   posts it as `application/x-www-form-urlencoded`.

Note: the coordinator also signs assertions for `access == mesh` routes; it rejects only `public`. Zeropoint v0.5.8
answers `mesh` routes with 403 before any redirect, so in practice this is unreachable.

---

## 5. Assertion (normative)

Source: `core/api/api.go:711-764`, `server/coord/gate.go:220-230`. Unchanged in v0.5.8.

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

`VerifyAssertion(key, token, aud, now)` (`core/api/api.go:740-764`). Any verifier MUST apply all of these:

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

The callback is `POST /_zp/callback`, on `user` routes only (`zeropoint/gate/gate.go:539-543`,
`zeropoint/gate/session.go:112-175`). Zeropoint reaches it only after the checks every request on the route gets
(§7.1 steps 1–8: Host, lease, route rules readable, jail, rate and in-flight cap, geo, canonical path); the path
and method allowlists and the cross-origin check (§7.4) do not apply to it. Zeropoint processes it as follows:

1. The request body is limited to 16 KiB, each read of it to 60 s (§7.5), and parsed as a form.
2. The `state` form field MUST be non-empty and equal (constant-time compare) **one of** the `__Host-zp_state`
   cookies the request carries. **Changed in v0.5.8:** every cookie of that name is tried, not only the first, so
   a cookie planted under the same name by another route's page cannot hide the real one.
3. `VerifyAssertion(cfg.assertion_key, assertion, route.host, now)` must pass, and `nonce` must equal the state.
4. `jti` must not be in the in-memory replay cache. Entries are kept until `exp + 1 min`.
5. Zeropoint then sets a session cookie:
   - name `__Host-zp_session`, value HMAC-SHA256 with a per-process random key,
   - Secure, HttpOnly, SameSite=Lax, Path /,
   - expiry `min(session_max, now + 15 min)`, or `now + 15 min` if `session_max` is zero.
6. **New in v0.5.8:** it logs one line `session created` with the username, user ID, route, client address, auth
   class and expiry (no assertion, cookie or state value).
7. It clears the state cookie (`Max-Age=-1`) and redirects with 303 to the `return` form field if it is a safe
   same-origin path, else to `/` (`safeReturn`, `zeropoint/gate/session.go:91-106`). Safe means all of: it starts
   with `/` but not `//`; it contains no `\` and no control byte (`< 0x20`, `0x7f`), neither raw nor after
   percent-decoding; its percent-decoded form does not start with `//`; and it parses as a URL with no scheme,
   host, user info or opaque part. This is stricter than the coordinator's normalization (§4), which does not
   look at percent-encoded bytes.

On later requests, a session is valid if **any** `__Host-zp_session` cookie the request carries has a valid MAC,
`aud` equal to the route host and an expiry in the future (`zeropoint/gate/session.go:43-68`; changed in v0.5.8,
which tries every cookie of that name).

Errors:

| Status | Text | When |
|---|---|---|
| 405 | `method not allowed` | method other than POST |
| 400 | `bad request` | form parse failed (including a body over 16 KiB) |
| 403 | `sign-in state mismatch; start again` | no state cookie, empty `state` field, or no state cookie equals the field |
| 403 | `sign-in failed` | assertion rejected |
| 403 | `sign-in failed (replayed)` | `jti` already used |

---

## 6. Constants

| Name | Value | Source |
|---|---|---|
| `GateLease` | 10 min | `server/coord/gate.go:26` |
| `RouteSessionTTL` | 15 min | `server/coord/gate.go:29` |
| `MaxAssertionLifetime` | 60 s | `core/api/api.go:730` |
| Assertion context | `"subspace-zeropoint-assertion-v1\x00"` | `core/api/api.go:727` |
| `state` max length (coordinator) | 128 bytes | `server/coord/gate.go:193` |
| Gate config rate limit, per node | 20 at once, then 1 per 5 s | `server/coord/limits.go:63` |
| Coordinator long-poll deadline (new in v0.5.8) | 55 s (`api.DefaultLongPoll`) | `core/api/api.go:48`, `server/coord/gate.go:94` |
| Daemon: prompt fetch / held poll / held socket call (new in v0.5.8) | 20 s / 75 s / 85 s (waiters answered `unchanged` after 80 s) | `client/daemon/gate.go:16-28`, `client/daemon/gate.go:83` |
| Daemon: callers waiting on one poll at most (new in v0.5.8) | 4 | `client/daemon/gate.go:27` |
| Daemon: gate socket connections at a time (new in v0.5.8) | 8 | `client/daemon/socket.go:175` |
| Zeropoint refresh | 30 s, on average, burst 2 (changed in v0.5.8) | `zeropoint/cmd/zeropoint/main.go:188`, `zeropoint/gate/gate.go:339-365` |
| Zeropoint `holdRoom` (new in v0.5.8) | 3 min | `zeropoint/gate/gate.go:175` |
| Zeropoint socket deadline: prompt / held (changed in v0.5.8) | 30 s / 100 s | `zeropoint/cmd/zeropoint/main.go:81-84` |
| Zeropoint default socket | `/var/run/subspace-gate.sock` (v0.2.1: `/var/run/subspace.sock`) | `zeropoint/cmd/zeropoint/main.go:44` |
| Daemon default gate socket / group | `/var/run/subspace-gate.sock` / `zeropoint` | `client/daemon/daemon.go:78-82` |
| Zeropoint default rate / jail | 20/s, burst 40 / 30 strikes in 10 min, jailed 10 min | `zeropoint/gate/limits.go:135-182` |
| Zeropoint IPv6 prefix factors (new in v0.5.8) | /64 ×1, /56 ×4, /48 ×16 | `zeropoint/gate/limits.go:33` |
| Zeropoint read / write stall limit (new in v0.5.8) | 60 s / 60 s | `zeropoint/gate/exchange.go:30-35` |

## 7. Zeropoint request handling (informative)

Source: `zeropoint/gate/gate.go:399-620`, `zeropoint/gate/limits.go`, `zeropoint/gate/exchange.go`,
`zeropoint/gate/headers.go`, `zeropoint/gate/session.go`, `zeropoint/gate/proxy.go`,
`zeropoint/gate/upgrades.go`, `zeropoint/gate/compress.go`. In v0.5.8 the gate package is split into these files
(`zeropoint/gate/gate.go:27-31`).

This section binds neither the client nor the coordinator. It is what a route target, and an operator writing
route rules, sees.

### 7.1 Order of checks

For every HTTPS request (`ServeHTTP`, `zeropoint/gate/gate.go:475-581`); HSTS (`max-age=63072000`) is always
sent, also after an upstream 1xx response:

1. **Host**: lowercased; it may carry a port only if it equals the HTTPS listener's port (from `--listen`, default
   443); the name must be 1–253 bytes of `[a-z0-9.-]`. Anything else is 400 `bad host`.
2. No config, or past `lease_expires`: 503 `gate configuration unavailable`.
3. Unknown host: the apex `gate_domain` returns `zeropoint\n`; any other host is 404. **New in v0.5.8:** a route
   whose `host` is not one DNS label directly under `gate_domain` is not a route at all (§7.8), so its name is
   404 here too.
4. **New in v0.5.8:** a route whose `rate` or `jail` does not parse (§7.2): 503 `route misconfigured`. Up to
   v0.5.7 zeropoint used the default rate or jail for it.
5. **New in v0.5.8:** `Sec-Fetch-Site: cross-site` or `same-site` marks the request as sent by another page; it
   is refused by the same rules as any other but never counts as a strike (§7.2).
6. Admission (§7.2): jailed on this route: 403 `forbidden`; over the rate, or over the in-flight cap (**new in
   v0.5.8**): 429 `too many requests` and a rate strike.
7. `geo` or `deny_anonymizers` set: 403 `route rule data unavailable` (no data in v0.5.8).
8. **Canonical path** (§7.3): otherwise 400 `bad request` and a strike.
9. `/_zp/callback` on a `user` route: §5.4.
10. Path prefix or method not allowed: a strike, then 404 `not found`.
11. **New in v0.5.8:** on a `user` or `mesh` route without `cross_origin`, a write or WebSocket upgrade from
    another origin (§7.4): 403 `cross-origin request refused`, no strike.
12. Access: `public` passes; `user` needs a session (else §4 redirect or 401); `mesh` and unknown modes get 403
    `this route's access mode is not available`.
13. **New in v0.5.8:** a declared `Content-Length` over `body_limit`: 413 `request body too large` and a strike,
    before the upstream is contacted (§7.5).
14. Header hygiene (§7.6), then proxying.

### 7.2 Clients, rate, in-flight cap and jail (changed in v0.5.8)

Source: `zeropoint/gate/limits.go:18-319`.

- **Per route and client.** Every table (rate buckets, in-flight counts, strikes, jail) is keyed by route ID and
  client, never by client alone: what a client does on one route cannot cost it another. Up to v0.5.7 the rate was
  per route and client, but strikes and the jail were per client across all routes.
- **Client keys.** An IPv4 address (IPv4-mapped addresses are unmapped), or for IPv6 three keys at once: the /64,
  the /56 and the /48. A request is admitted only if all its keys are. The /56 gets 4 times and the /48 16 times
  the route's allowance: burst, rate, in-flight cap and jail threshold. Up to v0.5.7 an IPv6 client was its /64
  only.
- **Rate:** a route's `N/s`, `N/m` or `N/h` gives `N` per unit with burst `max(N, 1)`; the default is 20/s with
  burst 40. A new bucket starts full. Tokens are taken only from a request that is admitted.
- **In-flight cap (new in v0.5.8):** a route serves at most `max(2 × burst, 16)` requests of one client key at a
  time (80 with the default rate), scaled by the prefix factor. Streams and WebSockets hold their slot while open.
- **Strikes:** a non-canonical path, a path or method the route does not serve, a body over `body_limit`
  (§7.5), and being over the rate or the in-flight cap. A rate or in-flight refusal counts as a strike at most
  once per jail window per key, so a burst of refused requests is one offence (new in v0.5.8). A request marked
  `Sec-Fetch-Site: cross-site` or `same-site` never counts as a strike, so a web page cannot get its visitors
  jailed (new in v0.5.8; a non-browser client can send the header too and then dodges only the jail).
- **Jail:** default 30 strikes within 10 min (a sliding window), which jails the key on this route for 10 min; a
  route's `N/d` jails after `N` strikes within `d`, for `d`. A jailed client gets 403 `forbidden`, which is not a
  strike.
- **Rule syntax (changed in v0.5.8).** `rate`: `N/s|m|h` with `N` a positive finite number (Go `ParseFloat`);
  `jail`: `N/D` with `N` a positive integer (Go `Atoi`) and `D` a positive Go duration. Anything else, `5/min`,
  `5/1d`, `NaN/s` or `5/0s` for example, is an error (`bad rate "…" (want N/s, N/m or N/h)`, `bad jail "…" (want
  N/duration, like 30/10m)`) and closes the route (§7.1 step 4). Up to v0.5.7 an unparseable value meant the
  default, `NaN/s` meant no rate limit, and `5/0s` no jail. The coordinator's own check (§2.2) is stricter, so a
  v0.5.8 coordinator never sends a value zeropoint cannot parse.
- The rate, strike and jail tables each keep at most 100,000 keys, evicting the least recently used.

### 7.3 Canonical path (changed in v0.5.8)

Source: `zeropoint/gate/gate.go:432-473`.

The request URL must have no `RawPath` and no opaque part, and the decoded path must start with `/`, be valid
UTF-8 (**new**), equal its `path.Clean` form (a trailing `/` allowed), and contain none of:

- `;`, `\`, `%`;
- a control character: below U+0020, U+007F–U+009F (**C1 new**), U+2028, U+2029 (**new**);
- **new:** a Unicode look-alike of `.`, `/`, `\`, `%` or `;` that NFKC normalization or a legacy code page turns
  into one: U+2024, U+2025, U+FE30, U+FE52, U+FF0E, U+2044, U+2215, U+29F8, U+FF0F, U+2216, U+29F5, U+29F9,
  U+FE68, U+FF3C, U+FE6A, U+FF05, U+FE54, U+FF1B. (U+2026, the ellipsis, is allowed.)

Other non-ASCII text is allowed.

### 7.4 Cross-origin writes on `user` and `mesh` routes (new in v0.5.8)

Source: `zeropoint/gate/gate.go:549-556`, `zeropoint/gate/headers.go:177-216`.

Routes are same-site with each other and with the coordinator, so `SameSite` cookies do not keep one route's
page from acting on another route with the visitor's session. On a `user` or `mesh` route whose `cross_origin`
is not set, zeropoint refuses with 403 `cross-origin request refused` (not a strike) a request that

- is state-changing (any method other than GET, HEAD and OPTIONS), or carries `Upgrade` with a `websocket` token
  (any method), **and**
- has `Sec-Fetch-Site` other than `same-origin` or `none`; or has no `Sec-Fetch-Site` and an `Origin` that is
  present and, lowercased, differs from the route's origin `https://<route host>` (with `:<port>` when the
  listener is not on 443).

A request with neither header (curl, an API client) passes. `/_zp/callback` is checked before this (§7.1) and
is exempt. `public` routes are never checked. `cross_origin: true` opts a route out, for an API meant to be
called from other origins' pages.

### 7.5 Bodies, stalls and deadlines (new in v0.5.8)

Source: `zeropoint/gate/exchange.go:19-277`, `zeropoint/gate/proxy.go:166-181`,
`zeropoint/cmd/zeropoint/main.go:224-230`.

- A request body with a declared `Content-Length` over `body_limit` gets 413 `request body too large` and a
  strike before the upstream is contacted. A body without a declared length is cut at the limit while it is
  forwarded; the upstream sees an aborted body, and the client gets 413 and a strike. Up to v0.5.7 the body was
  cut at the limit and the client got the proxy's 502.
- Each read of a request body may wait at most 60 s (`ReadIdle`); a stalled body ends the request with 408
  `request timeout` (no strike). Each write of a response may be stuck at most 60 s (`WriteIdle`); on HTTP/2 the
  connection also has a 60 s `WriteByteTimeout`. The last flush of a response and the server's read of an unread
  body after the handler returns are bounded the same way. Downloads, uploads and streams of any length are
  unaffected while bytes move. The HTTPS server keeps its 10 s header timeout and 2 min idle timeout, and has no
  overall read or write timeout.
- An upstream failure otherwise gives 502 `upstream unavailable`.

### 7.6 Headers, cookies and the upstream (changed in v0.5.8)

Source: `zeropoint/gate/headers.go:10-175`, `zeropoint/gate/headers.go:218-248`, `zeropoint/gate/proxy.go:24-183`.

- The upstream request's `Host` is always the route host (`<label>.<gate_domain>`), never the client's spelling.
- **Stripped from client requests:** `Forwarded`, every `X-Forwarded-*`, every `Zeropoint-*`, every header whose
  name contains `_`, and (**new in v0.5.8**) `Forwarded-For`, `X-Forwarded`, `X-Real-IP`, `X-Client-IP`,
  `Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, `X-Cluster-Client-IP`, `Fastly-Client-IP`,
  `X-Originating-IP`, `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL` and
  `X-Rewrite-URL` (names compared case-insensitively). A `_method` field in a form body is not filtered.
- **Cookies (changed in v0.5.8):** the `Cookie` header reaches the upstream byte for byte, minus the cookies in
  zeropoint's namespace: a pair whose name starts with `__Host-zp_` in any letter case, or a nameless pair whose
  value does. Up to v0.5.7 zeropoint parsed the cookies and wrote them out again, which dropped every value with
  a quote, a space or a non-ASCII byte.
- **Upgrades (since v0.5.6, unchanged;** `plainUnlessWebSocket`, `zeropoint/gate/headers.go:100-125`; test
  `TestOnlyWebSocketUpgrades`, `zeropoint/gate/gate_test.go:570-595`**):** only a WebSocket upgrade reaches the
  upstream as an upgrade. A request with no `Upgrade` header, or with exactly one `Upgrade` header line whose
  value is `websocket` (surrounding space trimmed, any letter case), is forwarded as is. Every other request that
  carries `Upgrade` is forwarded as the plain request it also is: zeropoint removes `Upgrade` and
  `HTTP2-Settings` and the tokens `upgrade` and `http2-settings` from `Connection`, keeping the other tokens.
  Up to v0.5.5 zeropoint forwarded any `Upgrade` and, once the upstream answered 101, copied bytes both ways
  unexamined (upstream commit 7da9ac7).
- **Set from the accepted TCP connection and the route only:** `Forwarded: for=<ip>;proto=https;host=<host>`
  (IPv6 written as `"[ip]"`), `X-Forwarded-For: <ip>`, `X-Forwarded-Host: <host>`, `X-Forwarded-Proto: https`,
  `Zeropoint-Client-IP: <ip>`, and `Zeropoint-User: <username>` for `user` routes. These are set after the
  proxy's own hop-by-hop processing, so a client can't remove them with `Connection`.
- **Responses:** upstream `Set-Cookie` headers lose any `Domain` attribute (host-only cookies), and upstream
  cookies in zeropoint's namespace (same rule as above, **case-insensitive and nameless ones new in v0.5.8**)
  are dropped. **New in v0.5.8:** of an upstream's `Clear-Site-Data`, only `"cache"`, `"storage"`,
  `"executionContexts"`, `"clientHints"`, `"prefetchCache"` and `"prerenderCache"` pass (`"cookies"` and `"*"`
  would clear the cookies of every route and of the coordinator); `Set-Cookie` and `Clear-Site-Data` on 1xx
  responses are removed.
- **Upstream transport:** 5 s dial timeout, 10 s TLS handshake timeout, 60 s response-header timeout, TLS ≥ 1.2,
  90 s idle connections, 16 per host. **New in v0.5.8:** a route keeps its transport, and the connections it
  holds, across configuration refreshes while target scheme, address and port, `target_fqdn` and, for `https`,
  `mesh_root` and the set of `revoked_serials` are unchanged; TLS sessions to the target are resumed, and the
  certificate checks of §3 run on resumed sessions too. Up to v0.5.7 every refresh rebuilt every transport, so the
  next request on each route dialed and handshook again.

### 7.7 Compression (new in v0.5.8)

Source: `zeropoint/gate/compress.go:15-141`.

On a route with `compress` **and** `access == "public"` (zeropoint checks the access mode itself too; `user` and
`mesh` routes are never compressed, because of BREACH), a response is gzipped when all of these hold:

- its status is 200–599 other than 204, 205, 206 and 304;
- it has no `Content-Encoding`, no `Content-Range`, and no `Cache-Control: no-transform`;
- its declared length, if any, is at least 1024 bytes;
- its `Content-Type` is `text/*` other than `text/event-stream`, `application/json`, `application/javascript`,
  `application/xml`, `*+json` or `*+xml`;
- the request's `Accept-Encoding` gives `gzip` or `x-gzip` a quality above 0 (or, with neither listed, `*` does).

For a compressible response zeropoint adds `Vary: Accept-Encoding` (unless `Vary` lists it or `*`) whether or not
this client gets gzip. When it compresses it sets `Content-Encoding: gzip`, removes `Content-Length`,
`Accept-Ranges`, `Content-MD5`, `Content-Digest`, `Repr-Digest` and `Digest`, and turns a strong `ETag` into a
weak one. A response that arrives without a declared length is flushed as each piece arrives.

### 7.8 WebSocket lifetime, certificates and listeners (changed in v0.5.8)

- **Upgraded connections** (`zeropoint/gate/upgrades.go:13-119`): an open WebSocket is closed (both ends) when
  - on a `user` route, the session that admitted it expires (at most 15 minutes after sign-in),
  - its route is removed, or changes in host, access, `cross_origin`, paths, methods, `geo`,
    `deny_anonymizers`, its rules stop parsing, or its upstream transport is replaced (§7.6) — a change of rate,
    jail, body limit or review date does not close it,
  - the configuration's lease ends without a newer configuration.

  Up to v0.5.7 an open WebSocket lasted as long as both ends kept it open. Ordinary requests are never cut short
  this way.
- **Route names** (`zeropoint/gate/gate.go:221-227`, `zeropoint/gate/gate.go:284-311`): a route whose `host` is
  not `<one DNS label>.<gate_domain>` (1–63 lowercase letters, digits and inner hyphens), or a configuration whose
  `gate_domain` is not a domain name, gets no listener entry and no certificate; zeropoint logs `route not served`
  once per route and reason.
- **Certificates** (`zeropoint/cmd/zeropoint/main.go:209-222`, `zeropoint/cmd/zeropoint/main.go:268-341`,
  `core/acme/manager.go:280-282`): ACME TLS-ALPN-01 for exactly the route hosts in the current configuration and
  the gate domain, or a static certificate via `--tls-cert/--tls-key`. **New in v0.5.8:** the set follows every
  configuration as it is installed (up to v0.5.7 it was looked at once per `--refresh`); a name whose route is
  gone is no longer renewed (its stored certificate stays and is used again if the route returns); one ACME
  account is shared by all names; renewal starts at the smaller of 30 days and a third of the certificate's
  lifetime before expiry (up to v0.5.7: 30 days); a TLS server name that is not a DNS name is refused before
  any lookup, and server names are quoted in logs.
- **Port 80** (`--http-listen`, default `:80`): redirects (301) to `https://<host><URI>` only for a valid Host
  (as in §7.1 step 1) that is a route host or `gate_domain` and a canonical path (§7.3); otherwise 400 or 404.
  It has a 5 s header timeout, 10 s read and write timeouts, 30 s idle timeout and a 16 KiB header limit
  (`zeropoint/cmd/zeropoint/main.go:235-245`, `zeropoint/gate/gate.go:583-602`). net/http's own error log goes
  through the structured logger, which quotes control bytes (new in v0.5.8).

### 7.9 Command line

`zeropoint serve [--socket PATH] [--listen :443] [--http-listen :80] [--data /var/lib/zeropoint]
[--acme-directory URL] [--tls-cert FILE --tls-key FILE] [--refresh 30s]`, `zeropoint routes [--socket PATH]`,
`zeropoint version` (`zeropoint/cmd/zeropoint/main.go:46-189`).

**`zeropoint routes` (changed in v0.5.8;** `zeropoint/cmd/zeropoint/main.go:146-177`,
`zeropoint/gate/gate.go:265-282`**)** makes one prompt `gate` call (no `known_version`) and prints:

```
version <version>, lease until <local YYYY-MM-DD HH:MM:SS>
HOST  TARGET  ACCESS  PATHS  REVIEW BY
<host>  <scheme>://<target fqdn>:<port>  <access>  [<paths>]  <YYYY-MM-DD>
...
not served: "<host>": <reason>
```

The `not served` lines (new) follow the table, one per route this version will not serve, with the first reason
in the order of §7.1: the host is not directly under the gate domain (`host "<host>" is not a name directly under
the gate domain <domain>`, or `gate domain: …`), or the rate or jail does not parse (§7.2).

## 8. Docs vs. code

- spec §3e `mesh` access: in v0.5.8, zeropoint fails `mesh` routes closed with 403. There is no local-daemon
  device assertion, and the client daemon has no loopback assertion endpoint.
- spec §3e "persisted `jti` replay cache": v0.5.8's cache is in memory only. Sessions are also lost on restart,
  because the HMAC key is per process.
- spec §3e "coordinator down: … `user` routes keep existing sessions until their TTL": v0.5.8 refuses everything,
  existing sessions included, once `lease_expires` passes (10 min after the last full configuration). Since v0.5.8
  open WebSockets are closed then too (§7.8).
- spec §3e "talks to the coordinator over mTLS with its host's node identity cert": v0.5.8 zeropoint never
  connects to the coordinator. It goes through the daemon's gate socket (§3).
- spec §3e "rate per client IP and per route": as built a client is an IPv4 address or an IPv6 /64, also counted
  at /56 and /48 (§7.2); spec §10 says so.
- spec §3e header hygiene lists `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `Zeropoint-*` and `__Host-zp_*`
  cookies. v0.5.8 strips more (§7.6); spec §10 lists them in kind.
- spec §5 lists `zeropoint status`, `zeropoint jail list|release <ip>` and `zeropoint data status`. v0.5.8 has
  only `serve`, `routes` and `version` (§7.9). The gate package has a `Jailed` listing
  (`zeropoint/gate/limits.go:321-344`) that no command uses.
- spec §10 "Gate configuration is a long-poll … answered on a change or at half that lease, 204 at the deadline;
  one poll per gate node" matches the code (§2.3). It does not say that the coordinator also answers at once when
  the named lease is later than one it would give, or that the replaced poll gets 429.
- spec §10 "Being over the rate or the in-flight cap is one strike per jail window": in code the window is
  counted from the last rate strike of that key on that route (`zeropoint/gate/limits.go:306-311`).
- spec §10 "An upgraded connection ends with the session that admitted it (15 minutes at most)": only `user`
  routes have a session; on `public` routes WebSockets end only with the route or the lease (§7.8).
- spec §10 "The gate tells the local daemon the configuration version it holds" is true only during the first
  half of its lease (§3); after that zeropoint asks for the whole configuration.
- `core/api/api.go:634-645` says requests from before v0.5.8 have "an empty body"; daemons up to v0.5.7 send `{}`,
  which the coordinator treats the same way.

## 9. Mixed-version interop

| zeropoint | daemon | coordinator | What happens |
|---|---|---|---|
| v0.5.8 | v0.5.8 | v0.5.8 | Long-poll end to end (§2.3, §3). |
| v0.5.8 | v0.5.8 | v0.5.7 | The daemon's poll is answered at once with a configuration (the body is ignored), which zeropoint takes; the pacer keeps it at one call per `--refresh`. `version` is the map version, and `cross_origin`/`compress` are never sent. |
| v0.5.8 | v0.5.7 | any | The daemon ignores `known_version` (unknown field) and answers at once; same pacing. |
| v0.5.6 / v0.5.7 | v0.5.8 | v0.5.8 | zeropoint never sends `known_version`, so every call is a prompt fetch with body `{}`, answered at once. It ignores `cross_origin` and `compress`, and has none of §7's v0.5.8 changes. |

- **Cross-origin writes (finding #39) need a v0.5.8 zeropoint.** A zeropoint of v0.5.7 or earlier forwards other
  origins' writes and WebSocket upgrades on `user` routes whatever the coordinator sends. Conversely, a v0.5.8
  zeropoint behind a v0.5.7 coordinator refuses them on **every** `user` route and nothing can opt a route out,
  because a v0.5.7 coordinator has no `cross_origin`: a `user` route serving a cross-origin browser API stops
  working until the coordinator is updated and the route is given `-cross-origin`.
- **Routes with unreadable rules.** A v0.5.8 coordinator leaves them out (404 at any zeropoint). A v0.5.7
  coordinator sends them: a v0.5.8 zeropoint answers them 503 `route misconfigured`, where an older zeropoint
  served them with the default rate or jail. `zeropoint routes` on the gate host lists them before a v0.5.8
  zeropoint is started.
- **Version.** A v0.5.7 zeropoint uses `version` only for display, so the digest is harmless to it. A replacement
  daemon that loses precision on `version` (§2.1) degrades the long-poll to prompt answers; it does not break the
  gate.
- **v0.5.8 zeropoint with a v0.2.x daemon:** the v0.2.x daemon has no gate socket, so zeropoint fails with
  `subspace daemon socket /var/run/subspace-gate.sock: … (is zeropoint's user in the zeropoint group?)` until it is
  started with `--socket /var/run/subspace.sock` (and its user is in the `subspace` group).
- **v0.2.x zeropoint with a v0.5.8 daemon:** it keeps using `/var/run/subspace.sock`; the v0.5.8 daemon still
  answers `gate` there for any caller that can connect, so it works as long as its user stays in the `subspace`
  group.
- **Revocation:** a coordinator that sends no `revoked_serials` (v0.2.x) gives zeropoint nothing to refuse; a
  v0.2.x zeropoint ignores the field.
- **Host header:** a zeropoint of v0.3.0 or later refuses (400) requests whose `Host` carries a port other than
  its listener's, and always sends the route host upstream.
- **Upgrades (since v0.5.6):** a zeropoint up to v0.5.5 forwards every `Upgrade` request to the route target; a
  later one forwards only WebSocket upgrades as upgrades (§7.6).
- **Rate limit:** what a zeropoint of any version meets with a coordinator of v0.5.7 or later and not with an
  older one is the 429 of §2; it reaches zeropoint as a failed fetch and is harmless at the default refresh.
- **Return paths:** a coordinator of v0.3.0 or later normalizes `return` values with `\` or control bytes to `/`;
  a v0.2.x coordinator passes them through and a v0.3.0+ zeropoint then redirects to `/` (§5.4). Either way the
  user lands on a same-origin path.

## 10. Open questions

- `GateRoute.extra` is defined but never populated. Its intended keys are unknown.
- (Resolved) Route host matching in `/zp/authorize` is case-sensitive, while zeropoint lowercases incoming `Host`.
  This cannot disagree in v0.5.8: route labels pass `validate.Label` (lowercase letters, digits, inner hyphens
  only, `core/model/model.go:643`, `core/validate/validate.go:23-41`) and `gate_domain` passes `validate.Domain`
  (every label lowercase, `core/validate/validate.go:62-81`). A coordinator MUST keep both lowercase; since v0.5.8
  zeropoint refuses a route host that is not (§7.8).
- `/zp/authorize` signs assertions for routes that the gate configuration leaves out because their rules don't
  check (§4 step 3). The assertion is useless there (zeropoint has no such route), so this looks harmless; upstream
  has not said whether it is intended.
