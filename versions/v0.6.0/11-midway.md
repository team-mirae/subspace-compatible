<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 11. midway contracts: gate config, assertions, `/midway/authorize`, daemon `gate` call

Release: **v0.6.0** (commit `3724ec6`, tag `v0.6.0`, branch `main`). Citations are `path:LINE` relative to commit
`3724ec6` (tag `v0.6.0`).

**Changes in v0.6.0 in this chapter** (upstream `v0.5.22..v0.6.0`, 10 commits; README §4). No field of the gate
configuration, the assertion, the callback or the daemon's `gate` call changed, and coordinator, daemon and gate of
the two releases work together in every combination (§9.6). What changed is how the gate deals with clients and upstreams:

- **Refused requests have a pace of their own** (§7, "Refused requests"): past it the client's connection waits. On
  HTTP/2 a connection's requests are taken up one after the other (§7.2).
- **A full listener** makes room in a crowded allocation first (IPv4 /16, IPv6 /32), and a connection that has just come
  is left alone for 3 s (§7.2).
- **Towards an upstream** (§7, "Proxying"): an answer's headers may hold 64 KiB; trailers of a request are not passed on; a
  request with a body the application may not expect is the last on its connection; more idle connections are kept, and
  few of them for a server with few workers; client headers are compared in a folded form.
- **At a stop** event streams are ended, and other requests have 10 s (§7, "Errors and TLS").
- **Coordinator:** a stop answers a waiting poll at once, with 503 (§2.3).

**Changes in v0.5.22 in this chapter** (upstream `v0.5.21..v0.5.22`, 11 commits; README §4). No field of the gate
configuration, the assertion, the callback or the daemon's `gate` call changed, and coordinator, daemon and gate of
the two releases work together in every combination (§9.5).

- **Coordinator:** the duration of a route's `jail` is at most 876000h, and a route with a longer one is not
  sent (§2.2); it logs a warning when a gate configuration gets large (§2).
- **Gate:** more client headers are stripped (§7, "Proxying"; the exact list is there); what the answers being
  compressed may hold in memory has a bound, past which an answer goes out as the upstream sent it (§7.2);
  over its memory bound the gate closes connections in another order, and the requests that waited are read in
  an order too (§7.2); `--max-conns` above what the memory has room for is used with a warning, and the
  start-up line has `compress_limit_mb` (§7.2); failed TLS handshakes are logged once a minute for each client
  (§7, "Errors and TLS"); a certificate from the ACME directory that has ended or not begun does not replace a
  valid one (§7, "Errors and TLS").
- **Owners' renames** have new limits, on the coordinator (§2.5; 03 §12.2).

**Changes in v0.5.21 in this chapter** (upstream `v0.5.20..v0.5.21`, 8 commits; README §4). No field
of the gate configuration, the assertion, the callback or the daemon's `gate` call changed.
**Gate:** an `https` upstream may present at most four certificates, and its chain is followed
through ECDSA P-256 keys only (§3; [01 §5.1](01-pki.md)); the certificates of the public names come
from an `https` ACME directory, and one that lacks a name asked for is refused (§7, "Errors and
TLS").

**Changes in v0.5.20 in this chapter** (upstream `v0.5.19..v0.5.20`, 8 commits; README §4). Nothing in the gate, its configuration, the assertion or
the callback changed; the help text of `-max-header-bytes` and the upstream documents say what a browser meets at that limit
(§7.2, §8).

**Changes in v0.5.19 in this chapter** (upstream `v0.5.18..v0.5.19`; README §4). No field of the gate configuration,
the assertion, the callback or the daemon's `gate` call changed.

- **Coordinator:** the answer with the gate configuration may be gzip-encoded for a caller that accepts it (§2;
  [03 §5.9](03-node-api.md)).
- **Gate:** its bounds are new or tighter, and have a section of their own (§7.2): 64 KiB of request headers (431 beyond),
  100 requests at a time on an HTTP/2 connection, a bound on the memory midway holds, a default of `--max-conns` that
  goes by that memory, and a client or site at its share of connections also makes room with a busy connection on which
  no request is at an upstream. `compress` covers more content types (§7).

**Changes in v0.5.18 in this chapter** (upstream `v0.5.17..v0.5.18`, 65 commits; README §4). No field of the gate configuration, the assertion or the callback changed. **Coordinator:** an assertion is signed for `user` routes only (§4 item 4); the page of `/midway/authorize` posts by itself only when the request that started the sign-in came from the route, which a new short-lived cookie `__Host-hs_route_signin` carries across the sign-in (§4 items 1 and 6); in a map it marks a gate host that may only answer a node, so that the node's punch calls tell it no interface address ([04 §5](04-netmap-and-policy.md)). **Gate (§7):** every proxied request, not only an upgraded connection, ends with its session, its route and the configuration lease, and one the upstream had not answered gets 503; a `GET` or `HEAD` under `/.well-known/` that the route does not serve is no strike; a client or a site at its share of connections makes room with its own longest-idle one; past the configuration's lease the port-80 listener answers 503 for every name. **Deployment (§7.1):** a new gate node is called `midway-1`, not `midway`, and enrolls with the coordinator fingerprint the master host gives.

**Changes in v0.5.17 in this chapter** (upstream `v0.5.16..v0.5.17`, six commits; README §4). Nothing in the gate's interfaces changed. The gate's own node may be named `midway` (the reference deployment's default) and now renews its certificate: at v0.5.16 a gate node enrolled under that name before the label was reserved was refused renewal and the gate failed closed once its configuration lease ran out ([00 §5.2](00-overview.md)).

`midway` is the inbound gate (until v0.5.14 named `zeropoint`; the code moved from `zeropoint/` to `midway/`, the
binary is `midway`, entry point `midway/cmd/midway`, package `midway/gate`). It is a separate binary that runs
next to a `subspace` daemon enrolled in a **gate tranche**. This document specifies only what the **coordinator**
(`master`) and the **client** must provide so that the real midway of this commit works. Midway's own behavior is
described where it constrains the other two (marked informative where it does not).

**Changes since v0.6.0-next in this chapter.** v0.6.0-next renamed the binary, its group, its data directory,
the headers it sets upstream and its landing text, and kept the old gate's `zp` names everywhere else. This
release renames the rest, **on the wire and in the browser**, so a coordinator and a gate MUST be of the same
side of this change (§9.1):

| What | v0.6.0-next | v0.5.16 | Where |
|---|---|---|---|
| Coordinator sign-in path (the path of `sign_in_url`) | `/zp/authorize` | **`/midway/authorize`** | §2.1, §4 |
| Gate callback path (the form's `action`) | `/_zp/callback` | **`/_midway/callback`** | §4, §5.4 |
| Assertion signing context | `subspace-zeropoint-assertion-v1\x00` (32 bytes) | **`subspace-midway-assertion-v1\x00`** (29 bytes) | §5.2 |
| Gate cookies | `__Host-zp_state`, `__Host-zp_session` | **`__Host-mw_state`**, **`__Host-mw_session`** | §4, §5.4 |
| Cookie namespace the gate keeps from upstreams | names starting `__Host-zp_` | names starting **`__Host-mw_`**, and still those starting `__Host-zp_` (below) | §7 |
| State-MAC context (gate only) | `zp-state\x00` | `midway-state\x00` | §4 |
| Sign-in page template, script and form id (coordinator) | `zp_post.html`, `zp.js`, `zp-post` | `midway_post.html`, `midway.js`, `midway-post` | §4 |
| Reserved labels | `_zp`, `zeropoint` | **`_midway`**, **`midway`** (`_zp` and `zeropoint` are no longer reserved) | 00 §5.2 |

The other change: **`gate_domain` can be changed after `master init`** (`master config set gate_domain`), which
moves every route to another public name (§2.4).

The commits after `2b5e305` (the commit an earlier draft of this chapter described) are the untagged
round-9 commits, v0.5.15 (`519639f`) and v0.5.16 (`8b04653`). In this chapter they add:

| Change | Introduced | Where |
|---|---|---|
| The gate strips client headers whose names start with `Zeropoint-` again, and again keeps cookies whose names start with `__Host-zp_` out of what an upstream receives and sets. It still sets and reads nothing under either name | round-9 | §7, §9.2, §9.3 |
| The gate proxies a route only to a private `target_ip`; a route with any other target answers 503 `route misconfigured` | round-9 | §2.2, §7 step 4 |
| The gate removes the stored certificate and key of a name that has had no route for 24 hours | round-9 | §2.4, §7 |
| The coordinator refuses a request body over 1 MiB at the gate endpoint (400) instead of answering by its first 1 MiB | round-9 | §2 |
| `master init` has no built-in `gate_domain`: `-gate-domain` is required | round-9 | §2.4 |
| A new node, or a node's new name, can't be named like a top-level domain. Route labels are not checked for it | round-9 | §2.5, §10; 00 §5.2 |
| Reference deployment: one unit file, installed from the build; the installer takes the artifact list only under a hash given by the deploying machine | round-9 | §7.1 |
| A node's owner can rename it, which changes `target_fqdn` of the routes to it as an admin's rename always did; a gate host is renamed by an admin only | v0.5.15 | §2.5 |
| Punch calls (a relayed peer is called through the relay to probe back): nothing in this chapter | v0.5.16 | 07 |

Nothing else in this chapter changed: the gate endpoint, `GateConfig`, `GateRoute`, `GateConfigRequest`, the
assertion payload and its verification rules and the daemon's `gate` call are those of v0.6.0-next, and so is
the gate's request handling apart from the rows above.

Changes from v0.5.12 to v0.6.0-next in this chapter (v0.5.13, v0.5.14 and the redesign):

- names: default gate-socket group `midway` (§3); upstream headers `Midway-User` and `Midway-Client-IP`, and
  client headers starting `Midway-` are stripped (§7; v0.6.0-next no longer stripped those starting
  `Zeropoint-`, and from round-9 the gate strips both); the gate domain's apex
  answers `midway\n`; data directory `/var/lib/midway`;
- sign-in: a navigation that another route's or site's page started gets a link page instead of a redirect;
  the gate's redirect carries `Referrer-Policy: origin`; the coordinator's sign-in page posts the assertion by itself only
  for a browser coming from the route or from the coordinator, else it shows a confirm button (§4);
- request handling (§7): a client's or site's 6to4/NAT64 address counts as the IPv4 address it carries; an
  upstream may take 5 minutes to start its answer, but past one minute only 64 requests per site wait on
  (others: 504); a minimum transfer rate; no write deadline on an HTTP/2 stream before the first write; at
  most 64 WebSockets per site; a full listener closes a busy connection of a site over its fair share; a
  change of the revoked serials replaces a route's upstream connections (and ends its WebSockets) only when
  a certificate they were opened with is newly revoked.

The coordinator's gate endpoint, the `GateConfig` format, the assertion payload and the daemon's `gate` call are
unchanged from v0.5.12 apart from the TLS name and pinned key the daemon uses to reach the coordinator (03, 06)
and the names in the table above.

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
browser ──▶ midway (route, no session) ──302──▶ https://<control_host>/midway/authorize?host&return&state
        ──(sign-in)──▶ form POST (by itself, or after a click) ──▶ https://<route host>/_midway/callback ──303──▶ <return>
midway ──plain TCP (http) or TLS (https) via the mesh (WireGuard)──▶ <target mesh IP>:<port>
```

---

## 2. `POST /api/v1/node/gate`

Source: `master/coord/gate.go:50-188`, `master/coord/nodeapi.go:45`.

- **Method:** `POST`. There is no GET handler, and a GET returns 405 from the Go mux.
  Note: the path constant is named `PathGateConfig` (`core/api/api.go:807-808`).
- **Authentication:** node mTLS (`nodeAuth`). The daemon reaches the coordinator under its mesh TLS name
  `master.<mesh_domain>` and trusts only the pinned mesh root (03), so the gate configuration — and with it
  `assertion_key` and `mesh_root` — is bound to the mesh root. The request arrives on one of the
  coordinator's node connections like any other node call; their limits are in 02 §8.5 (from round-9 they
  include a share per owner and a new look at each connection's node and certificate every 30 s,
  `master/cmd/master/listen.go:239-262`), and none of them is particular to a gate.
- **Request body:** a `GateConfigRequest` JSON object (§2.3), or nothing. The coordinator MUST accept an empty
  body, a body of white space only and `{}` as a request without a version, answered at once. The body must
  arrive within 15 s and be at most 1 MiB (`readBody`, `master/coord/nodeapi.go:70-74,103-108`,
  `core/ratelimit/body.go:19-55`); a body that is late, that is longer or that isn't a JSON object of the
  right shape is 400. Through `2b5e305` a longer body was cut off at 1 MiB and answered by what that much of
  it decoded to; from round-9 it is refused whatever it starts with. Upstream's daemon sends under 100 bytes.
- **Rate limit:** per node, a bucket of 20 requests refilled with one every 5 s (`limitGateConfig`,
  `master/coord/limits.go:103`). Over it: 429 with `Retry-After: <seconds>` and
  `{"error":"too many requests; try again in <N>s"}` (`master/coord/limits.go:398-409`; 03 has the limiter's
  rules). A gate that asks once every 30 s, or long-polls (§2.3), stays far below it.
- **Size (new in v0.5.22):** a configuration is sent whatever its size. From 3 MiB of JSON on, before compression, the
  coordinator logs the warning `a gate configuration is near the size a relay reads, or over it`, once an hour for
  each gate at the most (`noteConfigSize`, `master/coord/gzip.go:66-92`): `revoked_serials` is the bulk of it, and
  relays, which get the same list, read no more than 4 MiB (08 §4.7). Upstream's daemon reads up to 64 MiB
  (`client/control/control.go:64,205-219`); a daemon built elsewhere SHOULD read well over 4 MiB. What bounds the list is
  in 13 §13.3.7.
- **Who may fetch:** the caller MUST meet all of these:
  - strict identity (else 409),
  - in a tranche with `gate = true`,
  - `Active` (not quarantined, disabled or key-expired; see `04`).

  Otherwise the coordinator returns 403.

Note: a tranche created with `gate` is always `exposed` (`master/coord/coord.go:359`).

| Status | Body |
|---|---|
| 200 | `GateConfig` (§2.1), gzip-encoded for a caller that accepts it (below) |
| 204 | none: a long-poll (§2.3) reached its deadline and the configuration is still the one the caller named |
| 400 | `{"error":"malformed request"}`: the body didn't arrive in time, is over 1 MiB or isn't a `GateConfigRequest` |
| 401 | node auth errors |
| 403 | `{"error":"only active nodes in a gate tranche get route configuration"}` |
| 409 | `{"error":"node identity changed; renew first"}` |
| 429 | `{"error":"too many requests; try again in <N>s"}` with `Retry-After: <N>`: the per-node rate limit |
| 429 | `{"error":"replaced by a newer poll from this node"}` with `Retry-After: 1`: a waiting long-poll was replaced (§2.3) |
| 503 | `{"error":"route assertion key not ready"}`: no route-assertion key (`EnsureRouteKey` runs at startup, `master/cmd/master/main.go:339`) |

Checks run in this order: node authentication (401), rate limit (429), strict identity (409), route key
present (503), body (400), gate tranche and `Active` (403) (`master/coord/nodeapi.go:45`,
`master/coord/gate.go:67-104`). The last check is repeated every time a waiting long-poll wakes, so a poll
held for a node that is disabled or moved out of the gate tranche meanwhile ends with 403.

**Compressed answers (new in v0.5.19).** The 200 answer has `Content-Encoding: gzip` when the request's
`Accept-Encoding` takes gzip and the JSON is 1024 bytes long or more (`master/coord/gate.go:110`,
`master/coord/gzip.go:40-64`; the rules, the padding included, are in [03 §5.9](03-node-api.md)). The JSON inside is the
one a caller without the header gets, and `version` (§2.1) is not affected. A daemon whose HTTP library adds
`Accept-Encoding` by itself (Go's does, and decodes) MUST decode the body before it parses it. Errors and 204
are never compressed, and nothing on the gate socket (§3) is.

### 2.1 `GateConfig` (`core/api/api.go:850-876`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `version` | uint64 | number | identifies the configuration apart from its two times; never 0. A digest (below), to be compared for equality only |
| `issued` | time | RFC 3339 nanoseconds, UTC | when issued |
| `lease_expires` | time | RFC 3339 nanoseconds, UTC | `issued + GateLease` (10 min, `master/coord/gate.go:26`, `master/coord/gate.go:150`). Midway refuses **everything** after this. |
| `gate_domain` | string | | `gate_domain` deployment variable, as the coordinator process read it when it started (§2.4) |
| `sign_in_url` | string | | `https://<control_host>/midway/authorize` (the coordinator's origin followed by that path, `master/coord/gate.go:151`). A gate MUST send browsers to this URL as given and MUST NOT build the path itself |
| `assertion_key` | bytes | standard base64 (32-byte raw Ed25519 public key) | route-assertion public key (still Ed25519, not sx1) |
| `mesh_root` | bytes | standard base64 of DER | mesh root CA certificate (X.509, ECDSA P-256) |
| `routes` | array of GateRoute | never `null`; `[]` when empty | routes this node serves |
| `callback_origin` | string | omitempty | the origin the coordinator's sign-in page posts assertions from, `https://<control_host>` (the coordinator's own origin, `master/coord/gate.go:150-152`). Midway refuses a sign-in callback whose `Origin` header is anything else (§5.4). Upstream always sends it |
| `revoked_serials` | array of string | omitempty | hex serials (lowercase, no leading zeros, Go `big.Int.Text(16)`) of mesh certificates upstreams must not present; the same list as the network map's (`revokedSerials`, `master/coord/netmap.go:595-632`, built once per mesh view, `master/coord/mesh.go:189`; see 04) |

`revoked_serials` lists, sorted and without duplicates, every unexpired certificate on record for each node
that is not `Active` (its node certificate, superseded ones included, and its service certificates), plus
every unexpired certificate revoked or retired before its expiry (issued for an owner, tranche or name the
node no longer has, or to a node since deleted); 01 §7 and 04 have the rules. It is the same list for every gate,
built once per change of the mesh. The coordinator MUST send it; midway MUST treat an absent list as empty
(`api.NewRevokedSet`, which lowercases each entry, `core/api/api.go:878-893`).

**`version`.** The coordinator MUST give two configurations the same `version` exactly when they agree in every
field other than `version`, `issued` and `lease_expires` (routes, keys, gate domain, sign-in URL, callback
origin, revoked serials), whenever and by whichever coordinator process they are built, and MUST NOT send 0.
The long-poll of §2.3 and the daemon's `gate` call (§3) rely on this: a `version` that changed with time
alone would answer every poll at once, and one that didn't change with the routes would withhold them.
Upstream computes it as the first 8 bytes (big-endian) of SHA-256 over the Go `encoding/json` encoding of
the `GateConfig` with `version` 0 and both times at Go's zero time, replacing a result of 0 by 1
(`master/coord/gate.go:179-186`). Midway and the daemon never recompute it; they MUST compare it for
equality only and MUST NOT order versions (a newer configuration may have a smaller one).

### 2.2 `GateRoute` (`core/api/api.go:827-848`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `id` | string | | route ID |
| `host` | string | | full public name `<label>.<gate_domain>` |
| `target_fqdn` | string | | target node FQDN `<node>.<tranche>.<mesh_domain>`; it changes when the target is renamed (§2.5) |
| `target_ip` | netip.Addr | text (e.g. `"10.97.0.7"`) | target mesh IPv4: the target node's address in `mesh_cidr`, so always a private address (00 §5.3). Midway serves no route whose `target_ip` is anything else (below) |
| `target_port` | uint16 | | upstream port |
| `upstream_scheme` | string | | `http` or `https` |
| `access` | string | | `public`, `user` or `mesh` |
| `paths` | []string | always present, non-empty (store validation) | path-prefix allowlist |
| `methods` | []string | omitempty | method allowlist, compared without regard to case; absent means GET and HEAD. Each is one of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` in any case (`core/model/model.go:782-783`) |
| `body_limit` | int64 | omitempty | max request body bytes; absent means unlimited |
| `rate` | string | omitempty | `N/s`, `N/m` or `N/h` requests per client; absent means midway's default (20/s). `N` is a plain decimal number above 0: digits with at most one point, no sign, exponent, `Inf` or `NaN` (`CheckRate`, `core/model/model.go:808-830`) |
| `jail` | string | omitempty | `N/<Go duration>`: `N` strikes within the duration jail a client for the duration; absent means midway's default (30/10m). `N` is a whole number above 0 (digits only) and the duration is above 0 and, from v0.5.22, at most **876000h** (100 years of 365 days; `CheckJail`, `core/model/model.go:832-854`). A gate MUST take every duration up to that; midway's own parser has no maximum (`midway/gate/limits.go:168-183`) |
| `geo` | string | omitempty | country rule (non-empty means fail closed: midway has no data for it) |
| `deny_anonymizers` | bool | omitempty | if true, fail closed (no data either) |
| `review_at` | time | RFC 3339 nanoseconds | review date |
| `cross_origin` | bool | omitempty | on a `user` or `mesh` route: pages of other origins may send state-changing requests and open WebSockets (§7). Absent means they are refused |
| `compress` | bool | omitempty | midway may gzip compressible responses the upstream sent uncompressed (§7). The coordinator sends `true` only for `access = public` routes, whatever the stored row says (`master/coord/gate.go:175-177`); midway ignores it on any other route |
| `extra` | map | omitempty | never set by upstream |

**Route selection** (`master/coord/gate.go:153-178`). A route is included if all of these hold, in store order
(ascending route ID):

- `status == "active"`,
- `now < review_at`,
- its gate is this node (`gate_node_id == caller`) **or** this node's tranche (`gate_tranche_id == caller.tranche`),
- its `rate`, `jail` and `methods` pass the checks in the table above (`Route.CheckRules`,
  `core/model/model.go:785-806`),
- the target node exists and is `Active`.

Routes whose target is inactive are silently omitted, so they fail closed.

**Rules that can't be read.** Both sides fail closed, and a replacement MUST do the same on its side:

- The coordinator MUST NOT store an **active** route whose rules fail the checks (a disabled one may keep
  them; `Route.Validate`, `core/model/model.go:767-774`), MUST refuse `compress` on a route that isn't
  `public` (`core/model/model.go:761-763`), and MUST leave an active route stored with such a rule (from
  before the checks existed) out of every `GateConfig` until it is corrected.
- Midway does not serve a route whose `rate` or `jail` it can't parse (503 `route misconfigured`), nor one
  whose `host` is not exactly one lowercase DNS label directly under a valid `gate_domain` (no table entry
  and no certificate; §7). `midway routes` lists both kinds as `not served: "<host>": <reason>`.
- From round-9 midway does not serve a route whose `target_ip` is not a private address either: once an
  IPv4-mapped IPv6 address is unmapped, it must be in `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or
  `fc00::/7` (`targetAddr`, `midway/gate/gate.go:324-335`). Loopback, link-local, public, shared
  (`100.64.0.0/10`), documentation, multicast and unspecified addresses and an absent `target_ip` all fail.
  Such a route keeps its table entry and its certificate, every request on it gets 503 `route misconfigured`
  (§7 step 4), midway opens no connection to the address, and `midway routes` lists it with the reason
  `target address <ip> is not a mesh address`. Midway checks `host`, `rate`, `jail` and `target_ip` in that
  order and reports the first that fails. A coordinator never sends such a route, because every mesh address
  is private (00 §5.3); the rule is the gate's own check of that, and a replacement gate MUST apply it. A
  replacement coordinator whose nodes had other addresses would have none of its routes served.

### 2.3 Long-poll: `GateConfigRequest`

Source: `core/api/api.go:810-825`, `master/coord/gate.go:86-138`.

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
review date or a node's keys expire, or the named lease reaches its half. The hold ends without a configuration in four ways:

| Event | Answer |
|---|---|
| the long-poll deadline, 55 s after the request's body was read (`Coordinator.LongPoll`, `api.DefaultLongPoll`, `core/api/api.go:50`) | **204**, no body. The caller keeps what it has, lease included: a 204 does **not** extend the lease |
| another polling request from the same node arrives | **429** `replaced by a newer poll from this node`, `Retry-After: 1`. One waiting poll per gate node; the newer one wins. Requests that don't poll neither replace a waiting poll nor are replaced |
| the client goes away | nothing |
| the coordinator stops (new in v0.6.0) | **503** `{"error":"the coordinator is stopping; try again"}` ([03 §5.4](03-node-api.md)); before, the poll held the stop up and its connection was then closed. The daemon and midway treat it as any other failure |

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
 "gate_domain":"gate.example.net","sign_in_url":"https://control.example.net/midway/authorize",
 "assertion_key":"q1b7...32 bytes...=","mesh_root":"MIIB...DER...",
 "routes":[{"id":"r_01","host":"calendar.gate.example.net","target_fqdn":"cal-1.cloud.mesh.example.net",
   "target_ip":"10.97.0.7","target_port":8443,"upstream_scheme":"https","access":"user",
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

### 2.4 When `gate_domain` changes (new since v0.6.0-next)

`gate_domain` only names where routes are published, and from this release it can be changed after
`master init` with `master config set gate_domain <domain>` (13 §13.6.10; `master/hostctl/relay.go:330-357`,
`master/db/db.go:431-460`). A route's stored `host` is its label alone (13), so the change moves **every**
route from `<label>.<old>` to `<label>.<new>` at once; nothing per route is edited.

`master init` gives it its first value, and from round-9 has no built-in one: `-gate-domain` is required, as
`-control-host`, `-mesh-domain`, `-mesh-cidr` and `-admin` are, and an init that lacks one of the five fails
with `init: -control-host, -mesh-domain, -gate-domain, -mesh-cidr and -admin are required`
(`master/cmd/master/main.go:118-134`; 13). Through `2b5e305` the three names defaulted to one network's own.

**Coordinator.**

- The command stores the new value (lowercased, a trailing dot removed) after the deployment checks of
  00 §5.1 with the new value in place, and refuses it while a DNS record's name is the new domain or a name
  above it (`dns name "<name>" would override the gate domain <domain>; delete it first`). It prints
  `gate_domain = <domain> (restart master to publish routes under it; point *.<domain> at the gates first)`.
- **The running coordinator keeps the old domain until it restarts**: `master serve` reads the deployment
  variables once, when it starts (`master/cmd/master/main.go:250-255`), and builds `GateConfig.gate_domain`,
  every `GateRoute.host` and the `host` it accepts at `/midway/authorize` from that copy
  (`master/coord/gate.go:48,150`). Until the restart gates are still sent the old names, and sign-ins for
  the old names still succeed.
- After the restart `gate_domain` and every route `host` in a `GateConfig` carry the new domain. `version`
  (§2.1) differs for that reason alone, so a gate that names the old version is answered at once. The
  route-assertion key, the mesh root and the callback origin do not change. `/midway/authorize` then accepts
  only the new names: a request whose `host` is an old name gets 403 `no such protected route` (§4), so a
  sign-in a browser started under the old name fails and has to start again under the new one.
- The root CA certificate is not reissued: its excluded names keep the `gate_domain` it was made with
  (01 §3.1). A coordinator MUST NOT rely on the excluded name for anything; the root permits no name outside
  `mesh_domain`, and `gate_domain` can never be inside `mesh_domain` (00 §5.1 rule 5).
- A replacement coordinator that applies the change without a restart MUST switch `gate_domain`, every
  route `host` and the accepted `host` of `/midway/authorize` together, in one configuration: a `GateConfig`
  whose routes are not directly under its own `gate_domain` is one whose routes midway does not serve (§2.2).

**Interop note:** between `config set gate_domain` and the restart, host commands answered by the running
coordinator still print route names under the old domain (`master route add`, `master route list`), while
`master config show` reads the stored value and shows the new one; DNS record checks (13) already use the
stored, new value.

**Gate.** A gate MUST take `gate_domain` and the route names from each configuration it receives and MUST
NOT keep either from an earlier one or from its own settings. Upstream midway, on the first configuration
that carries the new domain (`install`, `midway/gate/gate.go:256-322`; `midway/cmd/midway/main.go:238-260,409-508`):

- serves the routes under their new names and answers the new apex; a request whose `Host` is an old name
  is an unknown host (404, §7 step 3), and with ACME a TLS handshake that names an old name fails as soon
  as its certificate is no longer managed (next item);
- requests a certificate for each new route name and for the new apex, and stops renewing the old names'
  certificates (from round-9 the stored ones, with their keys, are removed from its disk once the old names
  have had no route for 24 hours, §7 "Errors and TLS"). With ACME this needs the new names to resolve to the gate
  **before** the coordinator restarts, which is why the command says to point `*.<domain>` at the gates
  first; until a name has a certificate its TLS handshakes fail. A gate started with `--tls-cert` needs a
  certificate that covers the new names;
- closes the WebSockets of every route (each route's old name is gone, §7 "Upgraded connections"), and
  starts new upstream connections for the routes under their new names;
- no longer accepts the sessions and sign-in state it issued for the old names: both are bound to the route
  host (`aud`, the state MAC, and `__Host-` cookies, which browsers send to the old host only), so every
  visitor signs in again.

**Client.** Nothing changes for a node that is not a gate host: `gate_domain` is in no network map. The
daemon on a gate host has nothing to do either, but it MUST hand each `GateConfig` on as received (§3,
obligation 4) and MUST NOT compare `gate_domain` or route names with those of an earlier configuration. Its
held poll ends with an error when the coordinator restarts; midway keeps what it has until its lease ends
(§3, Refresh) and gets the new configuration with its next call.

### 2.5 When a node is renamed (owners rename their nodes from v0.5.15)

A route's public name is its own label under `gate_domain` and names no node, so renaming a node changes no
route `host`, no public certificate, no session and nothing about sign-in. What it does change depends on
which node is renamed. An admin could always rename a node (`master node rename`, 13 §13.6.4). From v0.5.15
the node's owner can too, on the node (`subspace rename`, which sends `POST /api/v1/node/rename`; 03, 12) or
on the account page (02). All three end in one function with the same effects (`RenameNode`,
`master/coord/rename.go:56-81`), so a gate needs nothing new for v0.5.15: it sees owners' renames exactly as
it saw admins'. Owners' renames are limited (03 §12.2; from v0.5.22 one is also refused while the node's service
certificates could not all be issued again), an admin's are not.

**The new name.** It is checked as a name at enrollment is (00 §5.2). From round-9 that includes not being a
top-level domain's label, for new names only (`validate.NodeName`, `core/validate/validate.go:32-46`,
`core/validate/tld.go`): a node that held such a name before keeps it, so a `target_fqdn` may still begin
with one, and a gate MUST NOT refuse or rewrite a `target_fqdn` on that ground. Route labels are not checked
against that list (§10).

**The target of a route is renamed.**

- The route stays, since it names its target by node ID: same `id`, `host`, `target_ip` and `target_port`.
  Its `target_fqdn` becomes `<new name>.<tranche>.<mesh_domain>`, so `version` (§2.1) changes and a gate
  waiting on the old version is answered at once (§2.3).
- Every certificate issued to the node that is still valid is revoked in the same commit, its service
  certificates included, and their serials are in `revoked_serials` of that configuration (`RetireCerts`,
  `core/model/model.go:524-537`; §2.1).
- Midway replaces the route's upstream connections and closes its open WebSockets, because `target_fqdn` is
  one of the things they depend on (§3; §7 "Upgraded connections"). On an `https` route it then accepts only
  a certificate with a DNS SAN equal to the new `target_fqdn` or under it (§3). Until the target has renewed
  its node certificate and holds a service certificate for the new name (03 §7, §8), requests on the route
  get 502 `upstream unavailable`. An `http` route only reconnects.

**A gate host is renamed.** Its owner can't do it: for a node in a gate tranche (and for a relay) the node
API answers 403 `{"error":"relays and midway hosts are renamed by an admin (master node rename)"}`, and the
account page refuses the same rename (`checkOwnRename`, `master/coord/rename.go:83-113`,
`master/coord/rename.go:197-203`). When an admin renames it, no `GateConfig` changes, since no field names
the gate node, but the node's certificates are revoked: its calls to the coordinator, the gate endpoint
included, are answered 409 until it has renewed (§2; 03 §2.3, §7). Upstream's daemon renews and repeats a
call that gets 409 (`session.call`, `client/daemon/sync.go:590-618`), so midway sees at most a failed `gate`
call and keeps the configuration it has meanwhile (§3, Refresh). A client that did not renew would leave
midway without a new lease, and midway refuses everything once the lease it holds ends.

---

## 3. Client daemon `gate` socket call (normative for the client)

The client daemon MUST implement the socket command `gate`, so that midway never holds the node key
(`client/daemon/commands.go:103-115`, `client/daemon/gate.go:48-104`). Only a node that serves as a gate needs
it in practice, but the command and the gate socket are part of every Linux daemon's socket protocol (12).

**Sockets.** The daemon answers `gate` on two Unix stream sockets (`client/daemon/daemon.go:62-84`,
`client/daemon/daemon.go:231-288`, `client/daemon/commands.go:179-197`):

| Socket | Default path | Daemon flag (`subspace daemon`) | Access | Commands |
|---|---|---|---|---|
| gate socket | `/var/run/subspace-gate.sock` | `-gate-socket PATH` (empty disables it) | owner root; group `-gate-group` (default **`midway`**, `DefaultGateGroup`, `client/daemon/daemon.go:80-84`) with mode 0660 if that group exists when the daemon starts and the chown succeeds, else mode 0600 | `gate` only; any other `cmd` gets `{"status":{…},"error":"this socket only answers gate"}`. No peer-credential check. |
| CLI socket | `/var/run/subspace.sock` | `-socket PATH` | group `subspace` (Linux) / `admin` (macOS), see 12 §12.2.1 | all commands; `gate` is allowed for every caller that can connect |

- Midway uses the **gate socket** by default (`midway/cmd/midway/main.go:43-46`,
  `midway/cmd/midway/main.go:153`, `midway/cmd/midway/main.go:186`). A replacement client MUST serve
  `gate` on the gate socket at its default path (unless disabled by flag), and MUST keep serving it on the CLI
  socket too, for midway instances started with `--socket /var/run/subspace.sock`.
- The group is looked up once, when the socket is created (`listenSocket`, `client/daemon/daemon.go:270-287`):
  a group created after the daemon started takes effect only at the daemon's next start.
- If the gate socket cannot be created, the daemon logs `gate socket unavailable` and runs without it.
- The daemon first refuses to start at all while another daemon answers `status` on the CLI socket
  (`CheckNoOtherDaemon`, `client/daemon/socket.go:261-277`, `client/daemon/daemon.go:220`; 12). Otherwise it
  removes any existing file at each path before listening, so the sockets are recreated on every start and
  after a self re-exec (`reexec`, 12 §12.2.4).

**Exchange.** Midway writes one JSON object, the daemon replies with one JSON object (newline-terminated by
`json.Encoder`), and the connection is then closed.

**Request**, exactly as midway sends it (`midway/cmd/midway/main.go:100-103`,
`midway/cmd/midway/main.go:129`):

```json
{"cmd":"gate"}
{"cmd":"gate","known_version":10449310297581043718}
```

`known_version` (`client/daemon/socket.go:34-39`) is the `version` of the `GateConfig` midway holds. It is left
out (Go `omitempty`; 0 means the same) when midway wants the configuration whatever its version: at startup,
for `midway routes`, and in the second half of its lease (Refresh, below).

**Response.** The daemon's generic `Response` object (`client/daemon/socket.go:43-61`):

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

Midway reads only `error`, `gate` and `unchanged`, in that order (`midway/cmd/midway/main.go:105-148`):

- a non-empty `error` is a failure,
- otherwise a non-null `gate` is the configuration, and midway takes it on even if its `version` is the
  one it named (that is how its lease is renewed),
- otherwise `unchanged: true` means it keeps what it has. Its lease is **not** extended. In answer to a
  request without `known_version` it is a failure (`midway/gate/gate.go:209-213`),
- anything else is a failure (`daemon returned no gate configuration`),
- a connect failure is reported as `subspace daemon socket <path>: <err> (is midway's user in the midway
  group?)` (`midway/cmd/midway/main.go:117-120`).

**Timing and bounds** (`client/daemon/socket.go:99-187`, `client/daemon/gate.go:16-28`):

| What | Value |
|---|---|
| Request size | at most 64 KiB; a larger one gets `{"status":{…},"error":"request too large"}` |
| Time to send the request | 10 s from accept |
| Time for the daemon to answer | 30 s; 85 s for a `gate` with a non-zero `known_version` (`gateCallWait`) |
| Connections served at once | gate socket: 8; CLI socket: 32 from group members and 16 from root, counted separately. One more gets `{"status":{…},"error":"the daemon is answering too many callers; try again in a moment"}` and is closed |
| Callers waiting for a change at once | 4, both sockets together (`maxGateWaiters`); one more is answered at once with the whole configuration |
| Midway's own deadline for the call | 30 s without `known_version`, 100 s with it (`midway/cmd/midway/main.go:82-89`, `midway/cmd/midway/main.go:124-128`) |

**Daemon obligations:**

1. With no tunnel session, return `the tunnel is down (subspace up)` (`client/daemon/daemon.go:1859-1868`).
2. **Fetch at once** when the request has no `known_version` (or 0), when the daemon has not handed out a
   configuration since it started or since `logout`, when `known_version` is not the `version` of the
   configuration it handed out last, or when 4 callers already wait: `POST /api/v1/node/gate` with the node
   certificate and a body without `known_version` and `lease_expires` (v0.5.16 sends `{}`), 20 s timeout.
   Return the decoded `GateConfig` and remember it as the one handed out
   (`client/daemon/gate.go:62-74`, `client/daemon/gate.go:106-121`).
3. **Wait for a change** otherwise: long-poll the coordinator (§2.3) with `known_version` and `lease_expires`
   taken from the configuration handed out last, exactly as received, with a 75 s timeout (55 s hold plus
   20 s). The daemon runs **one** such poll at a time and every caller that waits shares it, because the
   coordinator keeps one poll per node and ends the older with 429
   (`client/daemon/gate.go:75-82`, `client/daemon/gate.go:123-144`, `client/control/control.go:625-646`).
   Then:
   - 200: remember the new configuration as the one handed out and return it as `gate`;
   - 204: return `unchanged: true`;
   - the poll hasn't ended after 80 s: return `unchanged: true` (`client/daemon/gate.go:83-96`);
   - anything else: return the error.
4. Return the decoded `GateConfig` unchanged. Every field in §2.1 and §2.2, `revoked_serials`, `callback_origin`,
   `cross_origin` and `compress` included, must survive the round trip, and `version` must survive exactly (see
   the interop note in §2.3).
5. On non-200/204 responses, return the error text as `coordinator: <error> (HTTP <code>)`
   (`client/control/control.go:203`, `client/control/control.go:287-295`).
6. The daemon does **not** itself check that it is in a gate tranche; the coordinator enforces that.
7. `logout` forgets the configuration handed out (`client/daemon/daemon.go:1511-1513`): the next enrollment
   may be with another coordinator.

A replacement client:

- MUST accept `known_version` in the request. It MAY ignore it and answer every `gate` at once with the
  configuration: midway then asks every `--refresh` (30 s).
- MUST NOT answer `unchanged` to a request without a non-zero `known_version`, and MUST NOT answer `unchanged`
  unless the coordinator's configuration for this node was, at some point during the call, still at the
  version named (a 204 to a poll that named it, or a poll for it still being held). In particular it MUST
  NOT answer `unchanged` from a cache without asking the coordinator: `unchanged` tells midway that no
  route, key or revoked serial has changed.
- MUST answer a held call before midway's 100 s deadline for it; v0.5.16 answers within 85 s.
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
  user `midway` before installing the daemon (`deploy/next/install-midway.sh:99-102`).
- A gate node gets no SSH certificates: the coordinator refuses `sshcert` for any node in a gate tranche with
  `gate nodes get no SSH certificates` (`master/coord/ssh.go:258-264`; 09).
- For `upstream_scheme = https`, the target serves a mesh **service certificate** (see `01`, `03`
  `/api/v1/node/service-cert`). Midway verifies it as follows (`verifyUpstream`,
  `midway/gate/proxy.go:268-285`), on every new connection and also when a TLS session is resumed
  (`midway/gate/proxy.go:212-236`):
  - at most **four** certificates are presented (new in v0.5.21); the target's own and its tranche's
    intermediate, as `service-cert` returns them, are two,
  - the chain must verify to `mesh_root` (EKU serverAuth, current time), with those of the other
    presented certificates that have an ECDSA P-256 key as intermediates (v0.5.21; the mesh's all
    have; [01 §5.1](01-pki.md)),
  - the leaf's serial MUST NOT be in `revoked_serials` (`upstream certificate is revoked`),
  - one of the leaf's DNS SANs must equal `target_fqdn` or end with `"." + target_fqdn`.

  A certificate that fails any of these fails the handshake (`bad_certificate` to the target; the
  reason is midway's own error, `upstream certificate: …` for the first two), and the visitor gets
  502 `upstream unavailable` (§7). A mesh service MUST therefore present the chain it was issued and
  no more than two certificates beside it.

  A route keeps its upstream connections across refreshes for as long as its scheme, target address,
  `target_fqdn` and (for https) `mesh_root` stay the same (`upstreamKey`, `midway/gate/proxy.go:45-174`,
  `midway/gate/gate.go:297-305`). A change of `revoked_serials` applies at once to every new handshake on the
  existing transport, but replaces the transport (closing its connections and the route's WebSockets) only
  when the serial of a certificate one of its connections was opened with is among the new list, or when it
  has accepted more than 64 different certificates (`upstream.admit`, `maxAccepted`,
  `midway/gate/proxy.go:75-79`, `midway/gate/proxy.go:243-266`). So a newly revoked serial takes effect for
  the next request; revoking an unrelated certificate (deleting any node) no longer ends every WebSocket.

**Refresh (informative)** (`midway/gate/gate.go:201-253`, `midway/gate/gate.go:389-441`):

- Midway fetches at startup and then calls the daemon again and again, at most once per `--refresh`
  (default 30 s) on average, with two calls saved up. A call the daemon held for 30 s or longer is followed
  by the next at once, so a route change reaches midway when it is made; a daemon that answers at once is
  asked every 30 s.
- It names its `version` only during the first half of the lease, measured from when the configuration
  arrived by its own clock, and only if that half is at least 3 minutes. Otherwise it asks for the whole
  configuration (no `known_version`), so the lease is renewed well before it ends whatever the daemon does.
- On failure it keeps the cached config until `lease_expires`. With no config, or after the lease, it
  answers 503 `gate configuration unavailable` (`midway/gate/gate.go:581-584`), and it also closes every open
  upgraded connection (WebSocket) when the lease ends (§7).

---

## 4. `GET /midway/authorize` (coordinator web)

Source: `master/web/web.go:1166-1252`, `master/coord/gate.go:190-238`. (Items 1, 4 and 6 changed in v0.5.18.)

**The gate's side** (`startSignIn`, `midway/gate/session.go:85-115`). Midway answers a request on a `user` route
that has no session as follows:

1. Not a top-level navigation (a GET with `Sec-Fetch-Mode: navigate`, or with an `Accept` header containing
   `text/html`): 401 `sign-in required`.
2. A navigation whose `Sec-Fetch-Site` is `cross-site` or `same-site` (started by another site's page, or
   another route's, since routes are same-site with each other): **401 with a link page** and no state
   cookie (`signInPage`, `midway/gate/session.go:117-136`). The page is `text/html; charset=utf-8` with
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
- `state` is 24 random bytes, base64url without padding (32 chars). It is also set as cookie `__Host-mw_state`
  (Secure, HttpOnly, SameSite=None, Max-Age 600, Path /; `midway/gate/session.go:24-29,106-107`). The cookie's
  value is `<state>.<mac>`, where `mac` is base64url (no padding) of HMAC-SHA256 under the gate's per-process
  key over `"midway-state\x00" ‖ <route host> ‖ "\x00" ‖ <state>` (`midway/gate/session.go:138-151`); the
  query's `state` is the bare value. The coordinator never sees the cookie.

**Query parameters:**

| Param | Meaning |
|---|---|
| `host` | the route's full public name. It MUST equal `<label>.<gate_domain>` of an active route exactly (case-sensitive). |
| `state` | nonce. Required, 1–128 bytes. It becomes the assertion `nonce`. |
| `return` | path to return to on the route. If it does not start with `/`, starts with `//`, or contains a control byte (`< 0x20`, `0x7f`) or `\`, it is replaced by `/` (`plainPath`, `master/web/web.go:263-273`). |

**Coordinator behavior:**

1. **No web session:** 303 to `/?next=` + url.QueryEscape(request URI). **(v0.5.18)** If this request
   came from the route (item 6), the 303 also sets the cookie

   ```
   __Host-hs_route_signin=<mark>; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Strict
   ```

   where `<mark>` is base64url without padding (43 chars) of HMAC-SHA-256, under a 32-byte key the
   coordinator draws at each start, over `<host> ‖ 0x00 ‖ <state>` (the two query parameters as
   received) (`master/web/web.go:46-48,312-328,1219-1237`). It tells the return trip that the sign-in
   was started from the route. `/midway/authorize` is one of the pages
   sign-in may return to (`master/web/web.go:242-261`); see `02`. `/zp/authorize` is no longer a route of the
   coordinator (it gets the mux's 404) and no longer a page sign-in returns to. The sign-in that follows is
   under the coordinator's sign-in limits (02; from round-9 its table of sign-ins in progress also has a cap
   per IPv4 /16 or IPv6 /32). `/midway/authorize` has no limit of its own before there is a session.
2. **Route check:** look up an active route with `RouteHost(r) == host` and `now < review_at`, where
   `RouteHost(r) = r.host + "." + gate_domain` (exact byte compare; route `host` labels are unique in the store,
   `master/db/db.go:690-692`). The user ID must be in `allowed_users`, or in the members of a
   group whose ID is in `allowed_groups`. The `return` parameter is normalized (rule in the table above) before
   these checks; the order of the error checks is: rate limit (item 3), route key, `state`, route
   lookup/`public`, membership (`master/web/web.go:1193-1204`, `master/coord/gate.go:192-226`).
3. **Rate limit:** every request that reaches this point takes a token from the signed-in user's limit for
   read requests, a bucket of 60 refilled with one a second and shared with the other pages and API reads of
   that user (`limitUser(s.asks, …)`, `master/web/web.go:1196-1199`, `master/web/web.go:102-103`; see `02`),
   because each success is a signature. Without a token the answer is the HTML error page with **429**, title
   `Slow down` and the text `too many requests; wait a moment and try again` (`master/web/web.go:114`); no
   assertion is signed.
4. **Errors:** rendered as the HTML error page with **403** and these texts:
   - `routes are not set up` (no route key),
   - `missing state` (empty or > 128 bytes),
   - `no such protected route` (not found, inactive, past review, or **(v0.5.18)** `access` other than
     `user`: up to v0.5.17 only `public` was refused here, and a `mesh` route answered a signed-in user
     with an assertion or with `you are not allowed to use this route`, which told them that the route
     exists and whether it lists them. A coordinator MUST answer for a route that is not a `user` route
     exactly as for one that does not exist),
   - `you are not allowed to use this route`.
5. **Success:** an assertion is signed (§5) and the answer is 200, an HTML page with these headers
   (`master/web/web.go:1205-1211`):

   ```
   Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; form-action https://<host>; frame-ancestors 'none'; base-uri 'none'
   Referrer-Policy: origin
   Cache-Control: no-store
   ```

   `Referrer-Policy: origin` (in place of the site-wide `no-referrer`) makes the browser's POST carry
   `Origin: https://<control_host>` (and a Referer of the origin alone) instead of `Origin: null`. A coordinator
   that sends `callback_origin` MUST serve this page so that browsers send that origin.

   The page contains (`master/web/templates/midway_post.html:5-17`):

   ```html
   <form id="midway-post" method="post" action="https://<host>/_midway/callback">
     <input type="hidden" name="assertion" value="<token>">
     <input type="hidden" name="state" value="<state>">
     <input type="hidden" name="return" value="<return>">
     ...
   </form>
   ```

   The form's `action` is `"https://" + host + "/_midway/callback"` (`master/coord/gate.go:237`): the callback
   path is fixed by the coordinator, so a gate MUST serve its callback at exactly `/_midway/callback`.

6. **Posting by itself or after a click** (`midwayFromRoute`, `master/web/web.go:1188-1192,1239-1252`). The
   coordinator decides whether the browser **came from the route**:
   - a request came from the route if `Sec-Fetch-Site` is absent or `none` (the user typed or
     bookmarked the address; a browser that sends no such header is taken at its word), or if the
     `Referer` parses as a URL with scheme `https`, no user info, and a host (`host[:port]` as
     written) equal to the `host` parameter, compared case-insensitively. **(Changed in v0.5.18:
     `Sec-Fetch-Site: same-origin` no longer counts.** Sign-in returns the browser here from the
     coordinator's own pages whoever sent it to sign in, and any page can start that trip with a link
     to `/midway/authorize` or to the sign-in page with it as `next`.)
   - with a session, the form posts by itself if **this** request came from the route, or if the
     request carries a cookie `__Host-hs_route_signin` whose value equals (constant-time) the mark of
     item 1 for this request's `host` and `state`: the request that sent the browser to sign in came
     from the route. The cookie is cleared (`Max-Age` negative, same attributes) by every request with
     a session that carries one, matching or not: it is used once.

   If it posts by itself, the page links `midway.js`, which submits the form on `DOMContentLoaded`; a `<noscript>` Continue
   button is the fallback, and the title is `Signing you in`. If it didn't (a navigation started by another
   route's or another site's page), the page links **no script**, its title is `Sign in to <host>`, and the
   form shows `Sign in to <host> as <username>?`, `Only continue if you just opened <host> yourself.` and a
   submit button `Sign in to <host>` (`master/web/templates/midway_post.html:1-18`, `master/web/static/midway.js`).
   The assertion in the page is the same either way, so a click later than its 60 s lifetime gets
   `sign-in failed` at the callback (§5.4).

   The page links the script and style sheet under names that carry a hash of their content,
   `/static/midway.<12 hex>.js` and `/static/app.<12 hex>.css` (`master/web/static.go:20-88`; see `02`); the plain
   names are still served. The assertion is **never** placed in a URL. The browser posts it as
   `application/x-www-form-urlencoded`.

**Interop notes:**

- The usual flow posts without a click: the gate's 302 sends the route's origin as `Referer`; if the
  browser has to sign in first, that same request sets the cookie of item 1, and the return from sign-in
  (`Sec-Fetch-Site: same-origin`) posts by itself because of it (v0.5.18; before, `same-origin` alone
  was enough). The mark dies with the coordinator process: a sign-in that spans a restart of the master,
  or takes more than 10 minutes, ends with the button. It takes a click when the browser sends `Sec-Fetch-Site: cross-site` or
  `same-site` and no matching `Referer`: a link from a route page served with `Referrer-Policy: no-referrer`
  once that route's session has expired, any gate that does not set `Referrer-Policy: origin` on its
  redirect, and a gate listening on a port other than 443 (its `Referer` host carries `:<port>`, which
  never equals `host`).
- A replacement gate MUST send `Referrer-Policy: origin` (or a policy that keeps the origin) on its redirect to
  `sign_in_url`, or every sign-in through it takes the extra click.

Note (closed in v0.5.18): up to v0.5.17 the coordinator also signed assertions for `access == mesh`
routes and rejected only `public`. Midway answers `mesh` routes with 403 before any redirect and takes an
assertion for none, so no such assertion was of use; what the answer gave away is in item 4.

---

## 5. Assertion (normative)

Source: `core/api/api.go:895-952`, `master/coord/gate.go:227-237`.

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
sig   = Ed25519(route_key, "subspace-midway-assertion-v1\x00" || payload)
```

- The context prefix is 29 bytes: the 28 ASCII bytes `subspace-midway-assertion-v1` followed by one NUL byte
  (`core/api/api.go:911`; hex `73756273706163652d6d69647761792d617373657274696f6e2d763100`). Through
  v0.6.0-next it was `subspace-zeropoint-assertion-v1\x00` (32 bytes): an assertion signed under one context
  never verifies under the other.
- The signature covers the payload bytes exactly as transmitted.
- The route key is the coordinator's single, global `route-assert` Ed25519 key (`master/ca/ca.go:295`). It is
  **not** an sx1 suite key (06): apart from the context, the assertion format is unchanged from v0.5.12. Its
  public half is
  `assertion_key` in `GateConfig`.

### 5.3 Verification

`VerifyAssertion(key, token, aud, now)` (`core/api/api.go:924-948`). Any verifier MUST apply all of these:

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

The callback is `POST /_midway/callback`, on `user` routes only (`midway/gate/gate.go:633-637`,
`midway/gate/session.go:193-264`). Midway reaches it only after the checks every request on the route gets
(§7: Host, lease, route rules readable, jail, rate and requests in flight, geo, canonical path); the path and
method allowlists and the cross-origin check (§7 step 10) do not apply to it: the form is posted by the
coordinator's page, which is another origin. Midway processes it as follows:

1. The request body is limited to 16 KiB and parsed as a form.
2. The `Origin` header MUST come from the coordinator's sign-in page (`callbackFromCoordinator`,
   `midway/gate/session.go:153-170`): with `callback_origin` set it MUST equal that origin (case-insensitive, a
   trailing `/` of `callback_origin` ignored), and nothing else is accepted, an absent `Origin` included; with
   no `callback_origin` (a coordinator whose page sends `Origin: null`) `null`, no `Origin`, or the scheme and
   host of `sign_in_url` pass. Otherwise 403 `sign-in must come from the coordinator's page`. A page of any
   other origin (another route's included) can't post an assertion it obtained to a route's callback.
3. The `state` form field MUST be non-empty, and one `__Host-mw_state` cookie MUST equal `<state>.<mac>` for
   this route (§4; constant-time compare). Every cookie the request carries under that name is tried and one
   match is enough, so a cookie planted under the same name can't hide the real one; the session cookie is read
   the same way (`midway/gate/session.go:52-77`, `midway/gate/session.go:213-228`). A cookie planted from
   elsewhere in the registrable domain (a nameless cookie older browsers send back under this name, or one set
   by another route) carries no MAC that verifies for this gate and route.
4. `VerifyAssertion(cfg.assertion_key, assertion, route.host, now)` must pass, and `nonce` must equal the
   `state` field.
5. `jti` must not be in the in-memory replay cache. Entries are kept until `exp + 1 min`.
6. Midway then sets a session cookie:
   - name `__Host-mw_session`; value `base64url(session JSON) "." base64url(HMAC-SHA256 of that JSON)`,
     both unpadded, under the gate's per-process random key; the JSON is `{"sub","name","aud","exp"}` with
     `aud` the route host (`midway/gate/session.go:38-50`). The value is opaque to everything but the gate
     process that made it,
   - Secure, HttpOnly, SameSite=Lax, Path /,
   - expiry `min(session_max, now + 15 min)`, or `now + 15 min` if `session_max` is zero.
7. It clears the state cookie (`Max-Age=-1`) and redirects with 303 to the `return` form field if it is a safe
   same-origin path, else to `/` (`safeReturn`, `midway/gate/session.go:172-187`). Safe means all of: it starts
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
| Coordinator long-poll hold | 55 s (`api.DefaultLongPoll`) | `core/api/api.go:50`, `master/coord/gate.go:94` |
| Gate endpoint rate limit | 20, then one per 5 s, per node | `master/coord/limits.go:103` |
| Request body deadline / size (coordinator) | 15 s / 1 MiB | `master/coord/nodeapi.go:74`, `core/api/api.go:49` |
| `RouteSessionTTL` | 15 min | `master/coord/gate.go:29` |
| `MaxAssertionLifetime` | 60 s | `core/api/api.go:914` |
| Assertion context | `"subspace-midway-assertion-v1\x00"` (29 bytes) | `core/api/api.go:911` |
| Coordinator sign-in path / gate callback path | `/midway/authorize` / `/_midway/callback` | `master/web/web.go:226`, `master/coord/gate.go:151,237`, `midway/gate/session.go:28` |
| Gate cookies | `__Host-mw_state`, `__Host-mw_session`; namespace prefix `__Host-mw_`, and `__Host-zp_` kept out of upstream traffic only | `midway/gate/session.go:25-27,31-36` |
| `state` max length (coordinator) | 128 bytes | `master/coord/gate.go:197` |
| `/midway/authorize` per-user limit | 60, then one per second (shared with other reads) | `master/web/web.go:102-103` |
| Daemon fetch / poll / socket-call time | 20 s / 75 s / 85 s | `client/daemon/gate.go:16-23` |
| Daemon callers waiting for a change | 4 | `client/daemon/gate.go:27` |
| Daemon gate-socket connections at once | 8 | `client/daemon/socket.go:126` |
| Daemon default gate socket / group | `/var/run/subspace-gate.sock` / `midway` | `client/daemon/daemon.go:81-84` |
| Midway socket-call deadline | 30 s; 100 s when it names a version | `midway/cmd/midway/main.go:86-89` |
| Midway refresh | at most one call per 30 s on average, two saved up | `midway/cmd/midway/main.go:193`, `midway/gate/gate.go:415-441` |
| Lease left when midway stops naming its version | half of the lease; never names it if that half is under 3 min | `midway/gate/gate.go:226-253` |
| Midway default socket | `/var/run/subspace-gate.sock` | `midway/cmd/midway/main.go:46` |
| Body read / response write stall (`ReadIdle`, `WriteIdle`) | 60 s each | `midway/gate/exchange.go:30-45` |
| Slowest transfer (`MinRate`, `ProgressGrace`) | 2048 bytes per second of waiting on the client, after 60 s | `midway/gate/exchange.go:56-63` |
| Upstream header timeout (`UpstreamHeaderTimeout`) | 5 min (`--upstream-header-timeout`, at least 1 s) | `midway/gate/proxy.go:36` |
| Long waits (`LongWaitAfter`, `DefaultMaxLongWaitsPerSite`) | past 1 min, 64 per site | `midway/gate/waits.go:18`, `midway/gate/waits.go:23` |
| Connection caps | 4096, or fewer by the memory bound (§7.2; v0.5.19) / 64 per client / 256 per site; HTTP listener a quarter of the first | `midway/gate/conns.go:21-41`, `midway/gate/memory.go:450-463` |
| Headers of a request (`defaultMaxHeader`, new in v0.5.19) and of an upstream's answer (`UpstreamMaxHeader`, new in v0.6.0; 10 MiB before) | 64 KiB each (`--max-header-bytes`, at least 4096); HTTP listener 16 KiB | `midway/cmd/midway/main.go:319-323`, `midway/cmd/midway/main.go:292` |
| Requests open on one HTTP/2 connection (`maxStreams`, new in v0.5.19) | 100 | `midway/cmd/midway/main.go:324-326` |
| Largest HTTP/2 frame taken (`maxFrame`, new in v0.6.0) | 16 KiB | `midway/cmd/midway/main.go:327-331` |
| Refusals of one client (`refusedBurst`, `refusedEvery`, `refusedWait`, new in v0.6.0) | 100, then 20 a second; four times that for a site; past it the connection waits 1 s | `midway/gate/pace.go:18-33` |
| Share of an allocation in a full listener (`allocationShare`), and how long a connection without a request is left alone (`settling`) (new in v0.6.0) | 1/16; 3 s | `midway/gate/conns.go:33-40` |
| Idle connections kept to an upstream (`maxIdleUpstream`, `upstreamIdle`; `fewIdle`, `fewFor`) (new in v0.6.0) | 64 a route, for 90 s; 16 for 10 min where the server has few workers | `midway/gate/proxy.go:63-72`, `midway/gate/workers.go:45-50` |
| Memory bound (new in v0.5.19) | a quarter of the host's or control group's memory (`--max-memory`, MiB, at least 64); 512 MiB where that isn't known | `midway/gate/memory.go:77-78,439-448` |
| Longest wait of an HTTP/2 request for memory (`memoryWait`, new in v0.5.19) | 10 s | `midway/gate/memory.go:54-56` |
| Memory per connection in the default of `--max-conns` (`connMemory`, new in v0.5.19) and in the warning on a larger number (v0.5.22) | 112 KiB of the bound | `midway/gate/memory.go:450-459` |
| Memory for answers being compressed (`CompressMemory`, new in v0.5.22) | a quarter of the memory bound, at least 1280 KiB; one client half of that, one site three quarters | `midway/gate/compress.go:175-212` |
| What one such answer counts for (`gzipMemory`), and what is compressed ahead of the client (`gzipAhead`) (new in v0.5.22) | 1280 KiB; 32 KiB | `midway/gate/compress.go:35-42` |
| Weights by which connections are closed for memory (`connWeight`, `requestWeight`, `restWeight`, `restLong`, new in v0.5.22) | 300 KiB; 80 KiB; 8000 KiB, after 100 ms | `midway/gate/memory.go:325-341` |
| Order of reading after memory was freed (`memoryTurn`, `memoryTurns`, `memoryShare`, `memoryFresh`, new in v0.5.22) | 1 ms per request's worth held, 100 at the most; an eighth of the bound every 5 ms | `midway/gate/memory.go:52-64` |
| Log lines about failed TLS handshakes (new in v0.5.22) and, since v0.6.0, about anything else Go's HTTP server reports (`Every`, `maxClients`, `maxKinds`) | one a minute per client, and per kind of message; 1024 clients and 64 kinds counted apart | `core/serverlog/serverlog.go:21-36` |
| WebSockets per site (`DefaultMaxUpgradesPerSite`) | 64 | `midway/gate/conns.go:32` |
| Certificates an upstream transport remembers (`maxAccepted`) | 64 | `midway/gate/proxy.go:79` |
| Addresses a route may be proxied to (`targetAddr`) | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` | `midway/gate/gate.go:330-335` |
| Stored certificate of a name without a route (`goneGrace`, `goneSuffix`) | removed after 24 h; marker file `<name>.pem.gone` | `midway/cmd/midway/main.go:439-447` |

## 7. Midway request handling (informative)

Source: `midway/gate/gate.go:475-749`, `midway/gate/limits.go`, `midway/gate/exchange.go`, `midway/gate/waits.go`,
`midway/gate/headers.go`, `midway/gate/session.go`, `midway/gate/proxy.go`, `midway/gate/upgrades.go`,
`midway/gate/conns.go`, `midway/gate/compress.go`, `midway/gate/memory.go`, `midway/gate/tlsconn.go`.

A **site** below is an IPv4 /24 or an IPv6 /48; a **client** is an IPv4 address or an IPv6 /64. Everywhere
midway counts clients or sites (rate, jail, in-flight, connection caps, long waits, WebSockets), an IPv6
address in `2002::/16` (6to4) counts as the IPv4 address in its bits 16–47, and one in `64:ff9b::/96` (NAT64)
as the IPv4 address in its last 32 bits; IPv4-mapped addresses are unmapped and zones dropped first
(`embeddedIPv4`, `midway/gate/conns.go:296-317`, `midway/gate/limits.go:43-61`). The address midway reports
upstream (`Midway-Client-IP` etc.) is the accepted address itself, unmapped but not converted.

**Order of checks** for every HTTPS request that reaches the gate's handler (one whose headers are too large
doesn't, §7.2) (`ServeHTTP`, `midway/gate/gate.go:551-694`); HSTS (`max-age=63072000`) is always sent:

1. **Host**: lowercased; it may carry a port only if it equals the HTTPS listener's port (from `--listen`,
   default 443); the name must be 1–253 bytes of `[a-z0-9.-]`. Anything else is 400 `bad host`.
   When the TLS connection carried a server name (SNI) and it is not the Host name (case-insensitive, trailing
   dots ignored), 421 `misdirected request` (`midway/gate/gate.go:566-576`): one route's certificate doesn't
   carry requests for another. A browser that reused a connection across names (a wildcard certificate)
   retries on a new connection, as HTTP/2 prescribes for 421. A connection without SNI is served by `Host`
   alone.
2. No config, or past `lease_expires`: 503 `gate configuration unavailable`.
3. Unknown host: the apex `gate_domain` returns `midway\n` (200, `midway/gate/gate.go:585-592`); any other host
   is 404. A route whose `host` is not one lowercase label directly under a valid `gate_domain` is unknown
   here (§2.2).
4. A route whose `rate` or `jail` can't be parsed, or (from round-9) whose `target_ip` is not a private
   address (§2.2): 503 `route misconfigured`.
5. Jail (403 `forbidden`), then the client's rate and its requests in flight on the route (429
   `too many requests`, and a strike of the rate kind).
6. `geo` or `deny_anonymizers` set: 403 `route rule data unavailable` (no data at v0.6.0).
7. **Canonical path**: the request URL must have no `RawPath` and no opaque part; the path must start with `/`,
   be valid UTF-8 once decoded, contain none of the refused characters and equal its `path.Clean` form (a
   trailing `/` allowed). Otherwise 400 `bad request` and a strike. Refused are `;`, `\`, `%`, control
   characters (below U+0020, U+007F–U+009F, U+2028, U+2029) and the characters that Unicode normalization or a
   legacy code page turns into `.`, `/`, `\`, `%` or `;`: U+2024, U+2025, U+FE30, U+FE52, U+FF0E, U+2044,
   U+2215, U+29F8, U+FF0F, U+2216, U+29F5, U+29F9, U+FE68, U+FF3C, U+FE6A, U+FF05, U+FE54, U+FF1B
   (`midway/gate/gate.go:508-549`). Other non-ASCII text passes.
8. Path `/_midway/callback` on a `user` route: §5.4 (a method other than POST gets its 405).
9. Path prefix or method not allowed: a strike, then 404 `not found`. **(v0.5.18;**
   `midway/gate/gate.go:638-649,728-731`**)** No strike when the request is a `GET` or `HEAD` whose path
   begins with `/.well-known/` (RFC 8615): clients that behave ask there before their first request (an
   MCP or OAuth client's discovery lookups, several per connect), often from an address many share, and
   a few connects used to jail it for everyone behind it. The answer is the same 404.
10. **Cross-origin** (`midway/gate/gate.go:650-657`, `midway/gate/headers.go:228-267`): on a route that is not
    `public` and has no `cross_origin`, a request with a method other than GET, HEAD or OPTIONS, or any request
    that asks for a WebSocket (`Upgrade` lists `websocket`), is refused with 403 `cross-origin request refused`
    unless `Sec-Fetch-Site` is `same-origin` or `none`, or `Sec-Fetch-Site` is absent and `Origin` is absent or
    equals the route's origin (`https://<host>`, with `:<port>` when the listener's port isn't 443; compared in
    lower case). Not a strike. A request with neither header (not a browser's page) passes.
11. Access: `public` passes; `user` needs a session (else §4: 401, link page or redirect); `mesh` and unknown
    modes get 403 `this route's access mode is not available`.
12. **Body limit**: a `Content-Length` above `body_limit` is 413 `request body too large` and a strike, before
    the upstream hears of the request. A body without a declared length is cut at the limit while it is
    forwarded, with the same answer and strike (`midway/gate/gate.go:671-679`, `midway/gate/proxy.go:344-352`).
13. **WebSockets per site**: after the request headers are cleaned (`Upgrade` survives only as a single
    `websocket`, below), a WebSocket request whose site already has 64 being served
    (`--max-websockets-per-site`, 0: no limit) gets 429 `too many open WebSockets`; not a strike. The count
    runs from before the upstream answers until the connection ends, on every access mode
    (`midway/gate/gate.go:681-692`, `midway/gate/upgrades.go:26-95`).

A request whose `Sec-Fetch-Site` is `cross-site` or `same-site` (sent by another page, another route's
included) is refused like any other but never counts as a strike (`midway/gate/gate.go:598-609`).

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

**Refused requests (new in v0.6.0;** `midway/gate/pace.go:14-113`, `midway/gate/gate.go:551-621,699-701`**).** Every request that
is answered before it counts against a route's rate and passes it (a bad Host, a name without a route, a jail, the rate itself), and
every request on port 80, counts as refused. A client is told so 100 times at once and then 20 times a second, a site four times
as much. Beyond that it still gets its answer, but the connection waits **1 s**: on HTTP/1.1 before the answer, on HTTP/2
before the next request is read. A request that a route admits ends the wait. Nothing a route would admit is refused for
this, and it is no strike. `OPTIONS *` goes the same way; before, Go's server answered it by itself.

**Slow and stalled clients** (`midway/gate/exchange.go:19-63`, `midway/gate/exchange.go:137-151`,
`midway/gate/exchange.go:225-276`, `midway/gate/exchange.go:331-360`):

- Each read of a request body and each write of a response has 60 s (`ReadIdle`, `WriteIdle`). A body that
  stalls gets 408 `request timeout` (`midway/gate/proxy.go:360-362`); a client that stops reading is cut off.
- Over one body or one response, the time midway spends waiting on the client may not exceed 60 s plus 1 s for
  every 2048 bytes moved so far (`MinRate`, `ProgressGrace`); the deadline of each read or write is cut to what
  is left. Time spent waiting on the upstream is not counted. There is no limit on the whole exchange.
- On HTTP/2 no write deadline runs on a stream until midway first writes to it (on HTTP/2 a deadline resets the
  stream when it passes, written to or not, which used to cut long polls at 60 s).

**Waiting for the upstream's answer** (`midway/gate/proxy.go:27-36`, `midway/gate/waits.go:11-103`):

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
  spelling (`midway/gate/proxy.go:316-318`).
- Midway strips client headers named `Forwarded`, `X-Real-IP`, `Forwarded-For`, `X-Forwarded`, `X-Client-IP`,
  `Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, `X-Cluster-Client-IP`, `Fastly-Client-IP`,
  `X-Originating-IP`, `CF-Connecting-IPv6`\*, `Fly-Client-IP`\*, `X-Azure-ClientIP`\*, `Proxy-Client-IP`\*,
  `WL-Proxy-Client-IP`\*, `X-Original-Forwarded-For`\*, `X-Host`\*, `X-Original-Host`\*,
  `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL`,
  `X-Rewrite-URL`, `X-Original-Method`\*, `X-Original-URI`\*, the headers an authenticating proxy uses to name
  the user (so an upstream configured to trust one can't be told the user by the client): `Remote-User`,
  `X-Remote-User`, `X-WebAuth-User`, `X-Auth-User`, `X-User`, `X-Username`, `X-Email`, `X-User-Email`,
  `X-Authenticated-User`, `X-Authenticated-Userid`, `X-Authenticated-Groups`, `X-Credential-Identifier`,
  `X-Userinfo`, `X-Id-Token`, `X-Access-Token`, `X-Preferred-Username`, `X-Goog-IAP-JWT-Assertion`,
  `X-MS-Token-AAD-Id-Token`, `X-MS-Token-AAD-Access-Token`, `X-Vouch-User`\*, `X-SSO-User`\*, `X-Client-Cert`,
  `X-Client-Verify`, `X-Client-DN`, `X-ARR-ClientCert`; every header whose name starts with `X-Forwarded-`,
  `Midway-`, `Zeropoint-`, `Remote-`, `X-Remote-`, `X-WebAuth-`, `X-Auth-Request-`, `X-Authentik-`,
  `X-Pomerium-`, `X-Goog-Authenticated-User-`, `X-MS-Client-Principal`, `X-Amzn-OIDC-`, `CF-Access-`,
  `X-Consumer-`, `Tailscale-User-`\*, `X-SSL-Client`, `SSL-Client` or `X-Client-Cert-` (case-insensitive); and
  every header whose name contains `_` (`midway/gate/headers.go:11-91`). Those marked \* are new in v0.5.22.
  This is the whole list; a gate built elsewhere SHOULD strip at least these, since an application behind it
  may be set to believe any of them. The names
  are compared whole and the prefixes at the start of the name, both without regard to case and, since v0.6.0, with every
  character that is no letter or digit read as `-` (`Midway.User` is `Midway-User` to an application that gets its headers
  as variables; `foldName`, `midway/gate/headers.go:61-91`); a header is
  removed with all its values. Midway names the user only in `Midway-User`. **`Zeropoint-*` is on the list
  again (round-9).** The gate set `Zeropoint-User` and `Zeropoint-Client-IP` under its earlier name; midway
  never sets them, and a client-sent header under that prefix no longer reaches the upstream (at
  v0.6.0-next and at `2b5e305` it did, as the client wrote it). An upstream therefore finds no `Zeropoint-*`
  header on any request. It MUST take the user from `Midway-User` and the client address from
  `Midway-Client-IP` (rules below), never from a `Zeropoint-*` header.
- **Cookies** (`midway/gate/headers.go:93-149`): the `Cookie` header is forwarded byte for byte except for
  cookies in midway's namespace, which are cut out: a name that starts with `__Host-mw_` or with `__Host-zp_`
  in any case, or a nameless cookie whose value starts so (`ownCookiePrefixes`,
  `midway/gate/session.go:24-36`). `__Host-zp_` is the prefix the gate used under its earlier name and is in
  the namespace again from round-9 (at `2b5e305` such cookies passed to the upstream, and an upstream could
  set them). Midway sets and reads nothing under it: a `__Host-zp_session` cookie is no session, and the
  prefix is only kept out of what an upstream receives and sets. In a `Cookie` line that holds such a
  cookie, the other pairs are kept as written and joined with `;`, and white space at the start of the
  result is dropped; a line that holds none is not touched, and a `Cookie` header left with nothing is
  removed.
- **Upgrades** (`midway/gate/headers.go:151-176`): only a request whose single `Upgrade` header is `websocket`
  is forwarded as an upgrade. Any other loses `Upgrade`, `HTTP2-Settings` and the matching `Connection` tokens
  and is forwarded as a plain request.
- **Every proxied request ends with what admitted it** (`midway/gate/upgrades.go:16-196`,
  `midway/gate/exchange.go:206-223,382-403`; **changed in v0.5.18**, when only upgraded connections were
  tracked and an event stream, a chunked download or a long poll went on after all three): a request
  that is being proxied, upgraded (a WebSocket) or not, is ended when the visitor's session expires (the
  `exp` of the session cookie's assertion, §5), when the
  configuration's lease ends, and when a refresh removes its route or changes its ID, host, `access`,
  `cross_origin`, `paths`, `methods`, `geo`, `deny_anonymizers` or upstream transport (target, scheme,
  `target_fqdn`, for https the mesh root, or a newly revoked serial of a certificate the route's upstream
  connections were opened with, §3), or makes it unreadable. A change of `rate`, `jail`, `body_limit` or
  `review_at` alone doesn't close it, nor does the revocation of an unrelated certificate. A request the
  upstream **had not answered yet** gets **503** `request ended with its session or route`
  (`midway/gate/proxy.go:356-359`); one whose answer was under way is cut (the stream is reset or the
  connection closed, an upgraded connection closed at both ends). A request that is over before any of
  the three is not affected, and the next request meets the checks above as any new one does. The gate
  logs `open requests ended: the route ended or changed` or `… the configuration lease ended` with the
  count. A gate MUST NOT go on serving a request past the end of the session, the route or the lease
  that admitted it.
- It sets, from the accepted TCP connection and the route only: `Forwarded: for=<ip>;proto=https;host=<host>`
  (IPv6 written as `"[ip]"`), `X-Forwarded-For: <ip>`, `X-Forwarded-Host: <host>`, `X-Forwarded-Proto: https`,
  `Midway-Client-IP: <ip>`, and `Midway-User: <username>` for `user` routes
  (`midway/gate/headers.go:178-195`, `midway/gate/proxy.go:316-331`). These are set after the proxy's own
  hop-by-hop processing, so a client can't remove them with `Connection`. Each is one value that replaces
  whatever was there. `<ip>` is the address of the accepted connection (above), never a value from a header;
  `<host>` is the route `host`; `<username>` is the `name` of the assertion the session was made from
  (§5.1). `Midway-User` is present exactly on the requests of a `user` route, which all carry a valid
  session; on a `public` route it is absent whatever the client sent. An upstream may trust these six
  headers, and of the names in the list above only these, and only on connections from the gate node's mesh
  address (04 has the packet filter that admits it).
- Upstream `Set-Cookie` headers lose any `Domain` attribute (host-only cookies), and upstream cookies in
  midway's namespace (as above, nameless ones included) are dropped (`midway/gate/headers.go:197-226`).
- Of an upstream's `Clear-Site-Data` only the directives `"cache"`, `"storage"`, `"executionContexts"`,
  `"clientHints"`, `"prefetchCache"` and `"prerenderCache"` are passed on (`"cookies"` and `"*"` would clear
  every route's cookies); informational (1xx) responses lose `Set-Cookie` and `Clear-Site-Data`
  (`midway/gate/headers.go:269-299`, `midway/gate/exchange.go:168-189`), and (v0.6.0) their `Content-Length`, which means
  nothing there.
- **Compression** (`midway/gate/compress.go:16-173`): on a `public` route with `compress`, a final response with
  a status other than 204, 205, 206 and 304, no `Content-Encoding`, no `Content-Range`, no
  `Cache-Control: no-transform`, a known length of at least 1024 bytes or an unknown length, and a type of
  `text/*` (except `text/event-stream`), `application/json`, `application/javascript`, `application/xml`,
  `*+json` or `*+xml`, or (new in v0.5.19; `compressibleType`, `midway/gate/compress.go:104-127`)
  `application/x-ndjson`, `application/x-javascript`, `application/wasm`, `font/ttf`, `font/otf`, `font/sfnt`,
  `font/collection`, `application/vnd.ms-fontobject`, `image/bmp`, `image/x-icon` or
  `image/vnd.microsoft.icon` gets `Vary: Accept-Encoding`, and is gzip-encoded for a client whose `Accept-Encoding`
  allows gzip, **if the memory for it has room (v0.5.22; §7.2)**. If not, the answer goes out at once as the
  upstream sent it, with its own `Content-Length`, `ETag` and digests, and with the `Vary`. So one URL may be
  answered in either form from one request to the next, as `Vary` and the weak `ETag` allow. The type is
  compared in lower case without its parameters. An event stream is never compressed, so that no event is held
  up in a decoder; newline-delimited JSON is. Then `Content-Length`, `Accept-Ranges` and digest headers are
  removed and a strong `ETag` becomes a weak one. Never on `user` or `mesh` routes. A `HEAD` gets the headers
  of the compressed `GET` whatever room there is. The operator is told to set `compress` only on a route that
  gives everyone the same bytes: the length of a compressed page depends on what is in it, and midway can't
  tell whether an application behind a `public` route has a sign-in of its own (docs/spec.md:501,886,
  `master/hostctl/commands.go:703,815`).
- **Bodies and trailers (new in v0.6.0;** `midway/gate/proxy.go:300-331`**).** Trailers of a request are not passed on, nor
  announced. A request with a body and a method other than POST, PUT and PATCH goes out with `Connection: close`: many
  applications never read such a body, and what is left of it would be taken for the next request, perhaps another
  visitor's.
- **Headers of an answer (new in v0.6.0;** `midway/gate/proxy.go:38-43,197-241`**).** They may hold 64 KiB, or what
  `--max-header-bytes` says; past that the visitor gets 502. An application that sends more has to send less or be given a
  larger number.
- **Connections to an upstream (changed in v0.6.0;** `midway/gate/workers.go:18-264`**).** A route keeps up to 64 idle ones for 90 s.
  Some servers have a worker for each connection, an idle one too, and take no more once all are in use. So when a request
  has waited for 1 s on a new connection, and nothing says that the application is only slow, the idle connections to
  that address are closed, those of every route that leads there, and for 10 minutes these routes keep 16 at the most. The same
  when the server refuses a new connection or closes it at once. Where the gate's host has no local port left, a request
  waits for one for up to 1 s, and then gets 502.
- Upstream transport: 5 s dial timeout, 10 s TLS handshake timeout, response-header timeout as above (5 min
  by default), TLS ≥ 1.2, TLS session resumption; kept across refreshes (§3) (`midway/gate/proxy.go:200-241`).

**Errors and TLS:**

- An upstream failure (including the header timeout) gives 502 `upstream unavailable`; a request cut for want
  of a long wait gives 504 `upstream timeout` (`midway/gate/proxy.go:344-375`).
- TLS: ACME TLS-ALPN-01 per route host and for `gate_domain`, or a static certificate via `--tls-cert/--tls-key`.
  The names with a certificate follow the route table (a served route's name is requested when it appears and
  no longer renewed once it is gone), all names share one ACME account, and a ClientHello whose server name is
  not a host name is refused before any lookup (`midway/cmd/midway/main.go:238-260`,
  `midway/cmd/midway/main.go:383-437,510-528`). **(v0.5.21)** `--acme-directory` has to be an
  `https` URL, unless its host is a loopback address or `localhost`: with another, midway starts,
  and every request for a certificate fails and is logged (`acme: the directory URL must be https:
  "<url>"`; `core/acme/client.go:121-149`). A certificate the CA issues that is not good for the
  name asked for is refused, and the one held stays in use; one that is already due for renewal when
  it is issued is served, and the next is asked for after 1 min, doubling to 1 h
  (`core/acme/manager.go:261-265,319-326`; the coordinator's client is the same code, [13
  §13.8](13-coordinator-internals.md)). **(v0.5.22)** One that has ended or not begun by the host's clock is refused
  too while the one held is valid, and a stored certificate that is due for renewal but valid is served from the start
  until there is another; the rules and the next try are in [13 §13.8](13-coordinator-internals.md)
  (`core/acme/manager.go:230-238,266-271,313-317`).
- **Stored certificates of names without a route** (round-9; ACME only; `prune`,
  `midway/cmd/midway/main.go:248-257,439-508`, `core/acme/manager.go:174-183`). Each name's certificate
  chain and private key are one file in `<--data>/acme`, named after the name in lower case with `.pem`
  added. After every configuration midway installs, and once at startup if it holds one, it looks at the
  stored `.pem` files. One whose name is neither a route `host` of the configuration nor its `gate_domain`
  gets an empty marker file next to it, `<file>.gone`, stamped with the current time. When a later look
  finds a marker 24 hours old or older (`goneGrace`), the `.pem` and the marker are removed. A name that is
  in the table again before then loses its marker and keeps its certificate, and the 24 hours start anew
  should it leave again. Nothing is marked or removed while midway holds no configuration with a valid
  `gate_domain`; the ACME account key (`acme-account.key`) is never removed; with `--tls-cert` there is
  nothing to look at. So the certificate of a deleted route, or of every old name after `gate_domain`
  changed (§2.4), leaves the gate's disk about a day after the name left the table, and a route taken away
  and put back within the day needs no new certificate. Through `2b5e305` the files stayed.
- **Failed TLS handshakes in the log (new in v0.5.22; informative;**
  `core/serverlog/serverlog.go`, `midway/cmd/midway/main.go:368-381`**).** One line for each client (an IPv4 address or an IPv6 /64) and
  minute: `TLS handshakes failed` at level Info with `client`, `count` and `err` (the last reason). The first
  failure is logged at once with `count=1`; at the end of each minute in which there were more, their number
  is. Of more than 1024 clients at a time the rest share the count and line of `client=others`. **(v0.6.0)** Whatever else
  Go's HTTP server reports has one line for each kind of message and minute in the same way, with `count`; before, each
  was a line. The coordinator's servers log so too ([13 §13.9.2](13-coordinator-internals.md)).
- HTTPS listener: TLS ≥ 1.2, `h2` and `http/1.1`, 10 s header timeout, 2 min idle timeout, HTTP/2 write-byte
  timeout 60 s, and (v0.5.19) 64 KiB of request headers and 100 requests per HTTP/2 connection
  (`midway/cmd/midway/main.go:231`, `midway/cmd/midway/main.go:350-366`). Since v0.6.0 midway ends idle connections itself: on
  HTTP/2 with a GOAWAY that names the last request taken.
- **Stopping (changed in v0.6.0;** `midway/cmd/midway/main.go:271-272,309-313`, `midway/gate/upgrades.go:38-72`**).** On SIGTERM
  midway takes no new connection, closes idle ones, ends event streams that a page listens to (`GET` with
  `text/event-stream`), which would never end by themselves, and gives other requests 10 s; WebSockets end at once, as before. A browser opens such a stream
  again by itself. Up to v0.5.22 one open stream held the stop up for the whole 10 s.
- **Connection caps, headers, requests per connection, memory:** §7.2.
- Port 80 (`--http-listen`, default `:80`): it redirects (301, without a body since v0.6.0) to `https://<host><URI>` only for a valid Host
  (as in step 1) that is a route host or `gate_domain` and a canonical path (step 7); otherwise 400 or 404.
  **(v0.5.18;** `midway/gate/gate.go:710-716`**)** With no configuration, or past `lease_expires`, it answers
  **503** `gate configuration unavailable` to every request with a valid Host and path, as the HTTPS side
  does (step 2), and says nothing of any name: up to v0.5.17 it went on answering 301 or 404 from a
  route table the gate no longer served. It
  has a 5 s header timeout, 10 s read and write timeouts, 30 s idle timeout and a 16 KiB header limit
  (`midway/cmd/midway/main.go:289-305`, `midway/gate/gate.go:696-726`).

**Command line:** `midway serve [--socket PATH] [--listen :443] [--http-listen :80] [--data /var/lib/midway]
[--acme-directory URL] [--tls-cert FILE --tls-key FILE] [--refresh 30s] [--max-conns N] [--max-conns-per-ip 64]
[--max-conns-per-site 256] [--max-websockets-per-site 64] [--upstream-header-timeout 5m]
[--max-header-bytes 65536] [--max-memory MIB] [--max-long-waits-per-site 64]`, `midway routes [--socket PATH]`,
`midway version` (prints `midway <version>`)
(`midway/cmd/midway/main.go:48-214`). `--max-header-bytes` and `--max-memory` are new in v0.5.19, since when
`--max-conns` defaults to 0, "what the memory has room for" (§7.2). `serve` refuses an
`--upstream-header-timeout` under 1 s,
a `--max-header-bytes` under 4096, a `--max-memory` other than 0 under 64 and a negative `--max-conns`. `--refresh`
is how often routes are fetched **at most** (§3, Refresh), and `midway routes` prints, after the table, one
line `not served: "<host>": <reason>` for every route this version won't serve
(`midway/cmd/midway/main.go:162-182`, `midway/gate/gate.go:324-372`): a `host` that is not a name directly
under the gate domain, a `rate` or `jail` it can't read, or a `target_ip` that is not a private address
(§2.2). Errors are printed as `midway: <err>`. (v0.5.18) On Linux `midway serve` first makes its process
undumpable (`prctl(PR_SET_DUMPABLE, 0)`; a failure is the warning `midway: warning: memory stays open to
same-user processes: …`). A build made at the tag prints `midway v0.6.0`: the build
scripts link `git describe --tags --always --dirty` into `core.Version` (`scripts/deploy-next.sh:89,335-339`,
`scripts/release.sh:171,190`).

### 7.1 Reference deployment (informative)

How upstream runs midway on a host of its own (`deploy/midway.service`, `deploy/next/install-midway.sh`,
`scripts/deploy-next.sh:115-139,305-356,490-509`; docs/deploy-next.md). None of it is on the wire, but a
replacement gate or client put on a host by these files has to work under them.

- **Not in the signed release.** The signed v0.5.22 manifest, like its predecessors, lists the client
  `subspace` alone, for darwin/arm64, linux/amd64 and linux/arm64 (10). `midway` is built with the other
  binaries by `scripts/deploy-next.sh build`, with the same toolchain and flags as a release (in the pinned
  build image from v0.5.19 on, 10 §7.1), and reaches its host through the deployment's own artifact store. The
  installer and the unit file come from the commit that was built (10 §7.4).
- **Installer** (`install-midway.sh BUCKET VERSION CONTROL_HOST NAME [FINGERPRINT]`, run as root; the fifth
  argument is new in v0.5.18). From round-9 it takes
  the artifact list `SHA256SUMS` only if its SHA-256 is the one the deploying machine passed in
  `SUMS_SHA256` (else `midway: SHA256SUMS in the bucket is not the one that was built; nothing was
  changed`), checks `linux-arm64/subspace`, `linux-arm64/midway` and `midway.service` against that list,
  and stops unless `/var/lib/midway` is a mount point. It then creates group and user `midway` before the
  daemon is installed (§3), keeps the binaries it replaces as `*.prev`, runs `subspace install`, installs
  the unit, and adds the drop-in `IPAddressDeny=169.254.169.254 fd00:ec2::254`. On a host whose daemon is
  already in the gate tranche it restarts `midway`. Otherwise it starts
  `subspace up --server https://<CONTROL_HOST> --fingerprint <FINGERPRINT> --tranche gate --name <NAME>` and leaves the approval code in
  `/var/log/midway-enroll.log`; `<NAME>` has to pass the rules for a new node name (00 §5.2; §2.5).
  **v0.5.18:** the fingerprint is the coordinator's, which `scripts/deploy-next.sh install-midway` reads
  from the master host with `master fingerprint` (12 §12.3.6) and passes on; a first enrollment without
  one is refused (`midway: no coordinator fingerprint to enroll with …`), so the gate host pins the
  coordinator that has it and not whatever answered for the control host's name with a certificate the web
  PKI takes (02 §3.7). The default `<NAME>` is `midway-1` (`MIDWAY_NAME`; it was `midway`, a name no new
  node can take since v0.5.16; a deployment whose gate node is called `midway` keeps it and sets
  `MIDWAY_NAME=midway`, 00 §5.2). The enrollment log, which holds the code that makes whoever enters it
  first the node's owner, is written under `umask 077` after any earlier one is removed. The script also
  keeps the `subspace` daemon from the instance metadata service with the same drop-in as `midway`'s, and
  loads an nftables table (`imds_guard`, `/etc/imds-guard.nft`, loaded at boot by `imds-guard.service`)
  that refuses the service's two addresses to every user id but root's.
- **Unit** (`deploy/midway.service`; from round-9 the installer installs this file as built and no longer
  writes a unit of its own). It runs
  `/usr/local/bin/midway serve -data /var/lib/midway -socket /var/run/subspace-gate.sock` as user and group
  `midway`, after and wanting `network-online.target` and `subspace.service`, with `Restart=always`,
  `RestartSec=2`, `StateDirectory=midway` (mode 0700), `UMask=0077` and `LimitNOFILE=65536`. Its only
  capability is `CAP_NET_BIND_SERVICE`, its only address families are `AF_UNIX`, `AF_INET` and `AF_INET6`,
  and the file system is read-only to it outside the state directory (`ProtectSystem=strict`,
  `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`). It also sets `NoNewPrivileges`, `LimitCORE=0`,
  `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectControlGroups`,
  `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible`, `RestrictNamespaces`, `RestrictRealtime`,
  `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute`, `RemoveIPC`,
  `SystemCallArchitectures=native` and `SystemCallFilter=@system-service` with
  `SystemCallErrorNumber=EPERM`. A gate under this unit can use its listeners, the gate socket, the mesh,
  its ACME directory and its state directory, and nothing else. The unit names none of the limits of §7.2 and sets
  no `MemoryMax`, so midway runs with their defaults there: a quarter of the host's memory, and the connections that
  gives room for.

### 7.2 Bounds: headers, HTTP/2 requests, connections, memory

How much a gate takes on at a time. None of it is in the gate configuration; all of it is set by midway's own flags.
A browser or an upstream application meets it as a 431, as a connection that closes, or as a request that waits. A
replacement gate SHOULD have bounds of its own for the same four things.

**Headers (new in v0.5.19).** The headers of a request on the HTTPS listener may hold 64 KiB (`--max-header-bytes`,
`midway/cmd/midway/main.go:199,319-323,350-366`; up to v0.5.18 Go's 1 MiB). More is refused
by Go's HTTP server, and the gate's own handler never sees such a request: it is no
strike, is not counted against a rate, is not logged, and its answer has no HSTS header. On HTTP/1.1 the answer is
**431** `Request Header Fields Too Large`, the connection is closed after it, and the request line counts too. On
HTTP/2 it is 431 only if the headers end in the frame that passes the limit; if another frame follows, for a frame
more than about twice what was left, and for a single field over the limit, the server ends the **connection** with
a GOAWAY, and every other request on it is lost. (So for a browser, which sends frames of 16 KiB, too large a cookie usually
is a connection that closes. Tried with Go 1.27.5.) Go also refuses more than **500** header fields, `Host` and the
HTTP/2 pseudo-fields counted, with 431 whatever their size; that bound is not new and midway has no flag for it. The server allows a little more than the number says (4 KiB on HTTP/1.1; on
HTTP/2, where 32 bytes are added for each field, 320 bytes, and that sum is what the server announces as
`SETTINGS_MAX_HEADER_LIST_SIZE`). An application that sets large cookies for the gate domain or a parent of it (one set
by a script, say; the gate makes those of an upstream host-only, §7) can bring a browser to this limit on every
route below that domain.

**HTTP/2 requests (new in v0.5.19).** A connection may have **100** requests open
(`SETTINGS_MAX_CONCURRENT_STREAMS`; `midway/cmd/midway/main.go:324-326,363-365`; Go's 250 before). A client that
keeps to the setting waits or opens another connection; one that opens more has the surplus reset.
**(v0.6.0)** Its requests are taken up **one at a time**: the next `HEADERS` frame is read once the one before is known to be
in time (a route admitted it, or it was refused within the pace of §7), or after 1 s
(`midway/gate/tlsconn.go:34-142`, `midway/gate/pace.go:96-113`). That is known as soon as the route's rate has been asked, so a
browser notices nothing; admitted requests run side by side as before. What Go answers by itself (431, a malformed
request) costs the connection the second. No frame may be larger than 16 KiB, the least the protocol allows a server to say
(`SETTINGS_MAX_FRAME_SIZE`; 1 MiB before).

**Connections** (`midway/gate/conns.go:17-88`, `midway/gate/conns.go:319-492`, `midway/cmd/midway/main.go:262-305`).
The HTTPS listener holds at most `--max-conns` connections, at most `--max-conns-per-ip` (64) per client and
`--max-conns-per-site` (256) per site; the port 80 listener a quarter of `--max-conns` (at least 1) with the same
per-client and per-site caps. The caps are applied before the TLS handshake. Clients behind one address (a NAT) share
its 64.

- **Default of `--max-conns` (changed in v0.5.19):** 4096, or one per 112 KiB of the memory bound (below) if that is
  fewer, but never under 256 (`DefaultConns`, `ConnRoom`, `midway/gate/memory.go:450-463`). With the default
  bound that is 4096 from 1.75 GiB of host memory on. A number the operator gives is taken as it is;
  **(v0.5.22)** if it is above what the memory has room for by the same rule, midway logs the warning
  `-max-conns is above what the memory limit has room for: with that many busy connections the host can run
  out of memory` at the start (`max_conns`, `room_for`, `memory_limit_mb`;
  `midway/cmd/midway/main.go:265-268`).
- A connection is **idle** while no request has come on it yet or between requests. It **rests** (v0.5.19) while no
  request on it is at an upstream: it is idle, or all its requests are ones the gate is still checking, or has refused or
  answered itself and whose body or answer the client is slow with. A request counts as at its upstream from when
  midway starts forwarding it until its answer is over (`midway/gate/exchange.go:382-403`); an open WebSocket does,
  and so does a slow upload or download.
- **At its share** (`midway/gate/conns.go:324-360`), a client or a site makes room for its next connection with its
  own longest-idle one, which is closed. **(Changed in v0.5.19)** If none is idle (since v0.6.0: none has been for 3 s), it is the one that has rested longest;
  the newcomer is closed on arrival only when every one of them has a request at an upstream. (In v0.5.18 the newcomer
  was closed as soon as none was idle; up to v0.5.17 always, so one user holding 64 idle connections kept everyone
  behind the same address, a carrier's NAT for example, off every route.)
- **When the listener is full (changed in v0.6.0;** `midway/gate/conns.go:43-88,428-492`**)**, whoever holds more than a share of it
  makes room, *the crowd*: the **allocation** (IPv4 /16, IPv6 /32) holding the most, if that is more than a sixteenth of the
  cap, or else the **site** holding the most, if that is more than its fair share (the cap divided by the number of
  sites, the newcomer's counted). If the newcomer's own allocation (or site) would hold as much as the crowd, it is the
  crowd. The first of these is closed:
  1. the crowd's longest-idle connection, if it has been idle for 3 s;
  2. anyone's longest-idle connection, if it has been idle for 3 s;
  3. if there is no crowd, or more than a quarter of the cap is idle: an idle one all the same, the one with the greatest
     product of its idle time and the number of idle ones in its allocation;
  4. of the crowd's site that holds the most, the longest-resting one, or if all have a request at an upstream the one busy
     longest; but where the newcomer belongs to the crowd and its site would hold as much as that one, the newcomer.

  With none of them the new connection is closed. Up to v0.5.22 there was no counting by allocation, so an IPv6 /32, which has
  65,536 sites, could hold the listener full with a site for each connection; and a connection that had just come was as
  good as one long idle.

**Memory (new in v0.5.19; what is closed and what is read first changed in v0.5.22;**
`midway/gate/memory.go:21-463`, `midway/gate/tlsconn.go:15-125`**).** What the process holds (its heap objects,
garbage not yet collected included, and its goroutines' stacks) has a bound: `--max-memory` in MiB, or by
default **a quarter** of the smaller of the host's memory (`MemTotal`) and its control group's limit (cgroup
v2 `memory.max`); 512 MiB where neither can be read (not on Linux). The bound is where midway starts to make
room, not a ceiling: only what is in the first item waits, everything else counts towards it and goes on.

- **What waits.** While the process is over the bound, or midway is still making room, an HTTP/2 connection
  doesn't read its next `HEADERS` or `DATA` frame: its next request, or the next part of an upload. It waits **10 s**
  at most and then reads on all the same; what the client sent after that frame on the same connection (window updates,
  pings) waits with it. Requests on HTTP/1.1, TLS handshakes and answers the client has not taken yet
  are not held back. (`waitForMemory`, `midway/gate/tlsconn.go:98-110`, `midway/gate/memory.go:156-223`.)
- **What is closed, and in which order (changed in v0.5.22).** Midway looks every 250 ms, and at once when a request
  waits. Over the bound it collects garbage. If that isn't enough it closes connections in rounds, those that hold the
  most first, and collects and looks again after each, until it is under the bound (`shed`, `closeSome`,
  `midway/gate/memory.go:276-423`). After each round it gives the closed ones up to 1 s to end. It goes on for about
  5 s at a time and, if it is still over the bound then, starts again a second later. In a round:
  - Each connection has a **weight**, an estimate of what it holds (`weightLocked`): 300 KiB, and 80 KiB for
    each of its requests at an upstream, and what its answers being compressed count for beyond one answer's
    1280 KiB (below), and 8000 KiB (a hundred requests' worth) if it is busy, has nothing at an upstream and
    has had nothing there for more than 100 ms.
  - Its **rank** is its weight times the weights of all its site's connections added up. For a connection with
    nothing at an upstream, idle ones included, the rank is four times that.
  - They are closed from the highest rank down, until what is closed is about the part of all the weights that
    the process is over its bound by (what it holds less the bound, divided by what it holds): one at least,
    and the next for as long as at least half its weight is still wanting. Among connections of equal rank
    chance decides, by client, and the equal ones of one client go together.

  So a connection with one or two requests at an upstream, from a site with few others, goes last. The
  requests on a closed connection fail for the client, those at an upstream (a WebSocket, a download) with it.
- **What is read first afterwards (new in v0.5.22;** `awaitMemory`, `turnOf`,
  `midway/gate/memory.go:140-154,179-242`**).** When room was made, a waiting request on a connection that
  holds nothing beside itself is read first, and any other 1 ms later for each 80 KiB its connection holds and
  each request it has read since, 100 ms at the most, if there still is room then. For those 100 ms, whether
  requests waited or not, no more of them are read at one look at the memory, every 5 ms, than an eighth of
  the bound has room for at 80 KiB each. Where the bound has not 380 KiB for every open connection nobody
  waits longer than another, and only the number at one look holds. No request waits more than the 10 s above.
- **Answers being compressed (new in v0.5.22;** `midway/gate/compress.go:26-42,175-338`**).** What they hold
  together is at most a **quarter of the bound** (1280 KiB at the least; `CompressMemory`); one client (an
  IPv4 address or an IPv6 /64) may have half of that and one site (a /24, a /48) three quarters, each at least
  one answer's worth. An answer counts 1280 KiB from its headers on until the upstream has sent all of it, and
  then the buffer with what the client has yet to take. One that would pass any of the three is not compressed
  and doesn't wait: it goes out as the upstream sent it (§7). For a body whose length the upstream stated, up
  to 32 KiB are compressed before the client is given any, so that one of ordinary size is done with its share
  early; a body of unknown length is passed on piece by piece as it comes, as before. Nothing is logged of an
  answer that found no room.
- **Log line** (warning): `over the memory limit: closed connections` with `connections` (how many were closed),
  `held_mb` (before), `now_mb` (after) and `limit_mb` (the bound). It is written when connections were closed or the
  process is still over the bound, not when collecting garbage was enough.
- **`GOMEMLIMIT`.** Unless that environment variable is set, midway sets the Go runtime's soft memory limit to one
  and a half times the bound (`midway/cmd/midway/main.go:274-281`), so that the collector runs more often
  before the process gets there.
- The port 80 listener's connections count towards the memory, but none of them is closed for it.
- **At the start** midway logs `midway serving` with `max_conns`, `memory_limit_mb` and, from v0.5.22,
  `compress_limit_mb` (what answers being compressed may hold), the values in force
  (`midway/cmd/midway/main.go:306`).

How a gate built elsewhere chooses what to close, to read first and to compress is its own affair; the numbers above are
upstream's. It SHOULD close a connection with nothing at an upstream before one with a request there, and
SHOULD NOT hold an answer back for want of memory to compress it with.

What a client of the gate SHOULD do is what HTTP asks of it anyway: open a new connection and repeat a request that is
safe to repeat when a connection closes under it.

## 8. Docs vs. code

- docs/spec.md §3e and §10 ("midway") describe the gate as this chapter does, under the same names: `midway`,
  `/midway/authorize`, `/_midway/callback`, the `__Host-mw_*` cookies and the `Midway-*` headers (§4, §5.4, §7).
  They agree with the code that midway fetches its routes from the daemon's gate socket and never connects to
  the coordinator (§3), that `mesh` routes and routes with a geo or anonymizer rule answer 403 (§7 steps 6 and
  11), and that the commands are `serve`, `routes` and `version` (spec §5; §7). docs/deploy-next.md describes
  how `deploy/next/install-midway.sh` installs it. The contract follows the code.
- spec §3e ("Routes") states the three round-9 rules as the code has them: a route is proxied only to a
  private address (else 503, and `midway routes` lists it as not served), the stored certificate and key of
  a name are removed when it has had no route for a day, and `Zeropoint-*` headers and `__Host-zp_*` cookies
  are stripped like midway's own and never set (§2.2, §7).
- spec §3e ("Failure behavior") says since v0.5.20 what midway does with the master down: it serves until its lease ends, 10
  minutes after the last configuration, then refuses everything, and sessions, which last 15, end with it. (Up to v0.5.19
  the spec let them last "until their TTL".) Every request in progress ends then too, WebSockets included (v0.5.18:
  every proxied request; before, only upgraded connections) (§7 step 2; `midway/gate/gate.go:581-583`).
- spec §3e lists "a replay cache for assertion ids" for every access mode. The cache is in memory only, and
  sessions are lost on a restart too, because the HMAC key is per process; a sign-in started before a restart
  starts again (§9).
- (v0.5.18) spec §3e and §10 were changed with the code and agree with it: the form at
  `/midway/authorize` "submits itself only when the navigation came from that route's own origin, or was
  typed or bookmarked", with the short-lived cookie for a browser that had to sign in first (§4); a
  `GET` or `HEAD` under `/.well-known/` that the route doesn't serve is no strike; a client or site at
  its share of connections makes room with its own longest-idle one; and a proxied request in progress
  "ends when the session that opened it does, when its route is removed or changes what it admits or
  where it leads, and when the gate's lease on its configuration runs out; one the upstream had not
  answered yet gets 503" (§7). The spec does not mention that the port-80 listener answers 503 past the
  lease, nor that an assertion is signed for `user` routes only.
- (v0.5.19) spec §5 lists the two new flags and §10 has the bounds of §7.2: "Connections" (the default of `-max-conns`,
  and making room with the connection longest without a request at an upstream), "Requests" (64 KiB of headers, 431,
  100 requests per HTTP/2 connection) and "Memory" (a quarter of the host's or control group's memory, what is held
  back for 10 s, what is closed in which order, the Go runtime's limit). They agree with the code. It leaves out that a
  negative or too small value is refused and that the bound is 512 MiB where the host's memory can't be read. On
  `-compress` it names the kinds of content and not the types (§7), and calls the JSON by lines simply JSON. Its
  "Compression" bullet says that gate configurations are gzipped from 1 KiB up (§2).
  `docs/operations.md` has the log line `over the memory limit: closed connections` and the 431 among its symptoms, and
  `docs/setup.md` and `docs/deploy-next.md` that the build runs in the build image (§7.1).
- (v0.5.21) spec §3e ("Certificates") says that `-acme-directory` is an `https` URL, "plain `http`
  only on a loopback address"; the code takes the host name `localhost` too (§7). Its §10 has the
  certificate that lacks a name and the one already due when issued ("midway"), and at most three
  certificates beside a peer's own, with ECDSA P-256 keys ("Node certificates and re-admission"), as
  the code does (§3, §7).
- (v0.5.20) The help text of `-max-header-bytes`, spec §10 ("Requests") and `docs/operations.md` now say that a request over
  the limit gets 431 "or", over HTTP/2, mostly a closed connection, as §7.2 has it.
- (v0.6.0) spec §3e and §10 ("midway") and `docs/operations.md` were changed with the code: the pace of refusals, one request
  at a time on HTTP/2, the full listener, the 64 KiB of an answer's headers, the servers with few workers and the stop.
  No difference was found.
- (v0.5.22) What changed in the documents agrees with the code. spec §3e: `-compress` is only for a route that
  gives everyone the same bytes (docs/spec.md:501), and the header names new on the list (docs/spec.md:505;
  for the rest it points to `midway/gate/headers.go`; the whole list is in §7). spec §10: a jail of at most
  876000h (docs/spec.md:854), what is closed and read first, the warning on `-max-conns` (docs/spec.md:884),
  the memory of answers being compressed (docs/spec.md:886), the lines about failed handshakes
  (docs/spec.md:888) and a certificate that has ended or not begun (docs/spec.md:889). The spec gives the
  order of closing in words and leaves out the weights of §7.2, and it does not say that an answer that found
  no room carries `Vary` (§7).
- The spec's notes on sign-in (§3e access modes: the 401 for requests that are not navigations, the link page,
  the click at `/midway/authorize`) and on the gate's limits (§10: rate, jail and strikes, header wait, long
  waits, WebSockets per site, busy-connection eviction, revocation scoping, compression only on `public`
  routes, the log line per sign-in, certificate renewal at the smaller of 30 days and a third of the lifetime)
  agree with the code (§4, §7, §7.2; `midway/gate/session.go:258`, `core/acme/manager.go:356-358`).

## 9. Compatibility

### 9.1 v0.6.0-next ↔ v0.5.16

The names of §4 and §5 changed on both sides at once, and neither side accepts the other's (upstream:
"master and midway upgrade together"). Per pair:

| Coordinator | Gate | Public routes | `user` routes |
|---|---|---|---|
| v0.5.16 | v0.5.16 | work | work |
| v0.5.16 | v0.6.0-next | work | **sign-in fails.** The gate follows `sign_in_url` to `/midway/authorize`, but the coordinator's page posts to `/_midway/callback`, which that gate does not treat as its callback (the POST is an ordinary request on the route and is refused like one: 404, 403 or 401, by the route's rules, §7), and the assertion is signed under a context that gate does not verify |
| v0.6.0-next | v0.5.16 | work | **sign-in fails.** The coordinator's page posts to `/_zp/callback`, which this gate does not treat as its callback, and signs under the old context |

- The gate configuration endpoint, `GateConfig`, the long-poll and the daemon's `gate` call are the same in
  both releases, so a gate of either release gets its routes from a daemon and coordinator of either, and
  public routes are served throughout. Only sign-in to `user` routes needs both sides on the same release.
- A **client daemon** of either release works with a gate and a coordinator of either: it carries
  `GateConfig` unchanged and takes no part in sign-in.
- Sessions do not survive the gate's upgrade whatever the order: the session key is per process (below), and
  the cookie's name changed. Browsers keep the old `__Host-zp_*` cookies until they expire (at most 15
  minutes, §5.4); a v0.5.16 gate takes none of them for a session and cuts them out of what the upstream
  receives (§7; a gate at `2b5e305` passed them to the upstream like any other cookie).
- A sign-in a browser had under way through `/zp/authorize` when the coordinator was upgraded ends at the
  mux's 404, or at `/home` when it was waiting at the sign-in page (`/zp/authorize` is no longer a `next`
  target, 02 §8.4); bookmarks of `/zp/authorize?…` get the 404.
- Reserved labels: a v0.5.16 coordinator refuses the name `midway` for nodes, tranches, routes and
  groups, and accepts `zeropoint` (00 §5.2). **A gate node enrolled as `midway` under v0.6.0-next** (the name
  the reference deployment gives it by default) keeps working until its row is next changed, and every
  change of it is then refused, the one its certificate renewal makes included; rename it when the
  coordinator is upgraded (00 §5.2, interop note; 13).
- Everything in this section holds for any commit from `2b5e305` on in the place of v0.5.16: the names
  changed between v0.6.0-next and `2b5e305`, and not since (§9.3).

### 9.2 v0.5.14 and earlier

v0.5.16 has **no compatibility with v0.5.14 and earlier**, the network before the redesign (00 §9.1).
v0.5.15 and v0.5.16 are releases of the redesigned network, the one the v0.6.0-next contract described;
"v0.5.x" in this chapter always means v0.5.14 and earlier. For the gate that means:

- A gate host needs a `subspace` daemon of the redesigned network, enrolled in it: a v0.5.x daemon can't enroll
  with or sync from a `master` (it pins an Ed25519 coordinator key where `master` has a 2727-byte sx1 key,
  expects the TLS name `hyperspace.<mesh_domain>` instead of `master.<mesh_domain>`, and sends a 1184-byte
  ML-KEM-768 static key where 1701-byte sx1 KEM keys are required; 03, 06).
- The daemon's gate socket defaults to group `midway`: a `zeropoint` user (group `zeropoint`) can't open it
  unless the daemon is started with `-gate-group zeropoint`.
- Upstreams that trust `Zeropoint-User` or `Zeropoint-Client-IP` MUST switch to `Midway-User` and
  `Midway-Client-IP`: midway doesn't set the old names. From round-9 it strips them from client requests
  again, so an upstream still reading them finds no user and no address; behind a gate of v0.6.0-next or of
  `2b5e305`, which passed them on, such an upstream took the client's word (§9.3).

What did not change, so the code paths for it are still live: the gate socket protocol and `GateConfig`,
`GateConfigRequest` and assertion formats are those of v0.5.12. The fallbacks in them remain and a replacement
MUST keep them working: the coordinator answers a request without `known_version` and `lease_expires` at once;
the daemon answers a `gate` without `known_version` at once; midway, given no `callback_origin`, accepts
`Origin: null`, no `Origin` or the origin of `sign_in_url` (§5.4); a gate that sends no `Referer` simply costs
its users a click at `/midway/authorize` (§4).

Other behavior a peer may notice:

- **State cookie:** a sign-in started before a midway restart or upgrade fails with `sign-in state mismatch`
  (the key is per process, as for sessions); starting again works.
- **421:** a client that sends requests for several route names over one connection (HTTP/2 connection reuse
  under a wildcard certificate) gets 421 for the names other than the SNI one; browsers retry on a new
  connection. Non-browser clients that don't must open one connection per name.
- **Host header:** midway refuses (400) requests whose `Host` carries a port other than its listener's, and
  always sends the route host upstream; upstreams that relied on seeing another `Host` (e.g. with a port) see
  the plain route name.

### 9.3 `2b5e305`, round-9 and v0.5.15 ↔ v0.5.16

Every commit from `2b5e305` on has the names of §4 and §5, so a coordinator, a gate and a client daemon of
any of them work together, sign-in to `user` routes included. `midway/` did not change after round-9: a gate
built at round-9, at v0.5.15 or at v0.5.16 behaves the same. What a mixed deployment shows:

| Pair | What happens |
|---|---|
| Gate at `2b5e305`, coordinator and daemon at v0.5.16 | Works. That gate passes client-sent `Zeropoint-*` headers and `__Host-zp_*` cookies to upstreams and lets upstreams set such cookies, dials whatever `target_ip` a route names, and keeps the stored certificates of names without a route. None of the three depends on the coordinator |
| Gate at v0.5.16, coordinator at `2b5e305` | Works. Every `target_ip` that coordinator sends is a mesh address, so a private one. It has no renames by owners; an admin's rename looks the same to the gate (§2.5) |
| Gate at v0.5.16 started on the data directory of a gate at `2b5e305` | With its first configuration it marks the stored certificates of names without a route, and removes them 24 hours later (§7). Sessions and sign-ins under way end with the restart, as with every restart (§9.2, state cookie) |
| Client daemon of one, coordinator or gate of another | Works: the `gate` call, the gate endpoint and `GateConfig` are the same in all of them. A daemon before v0.5.15 has no `rename` command, which the owner of a gate host could not use anyway (§2.5) |
| A request body over 1 MiB at the gate endpoint | 400 from a coordinator from round-9 on; one at `2b5e305` answers by the first 1 MiB (400 unless that much decodes). No upstream daemon sends one (§2) |

- **Upstream applications** see the difference between the gates in one place. Behind a gate at `2b5e305`
  (or v0.6.0-next) a `Zeropoint-*` request header is whatever the client sent; behind a gate from round-9 on
  there is none. An upstream MUST NOT trust `Zeropoint-*` behind either, and behind the newer one it has
  nothing to read there.
- **`__Host-zp_*` cookies.** An upstream that set a cookie under that prefix through a gate at `2b5e305` no
  longer gets it back, and can no longer set it, once the gate is at round-9 or later.
- **Node names.** A coordinator from round-9 on refuses a new node name that is a top-level domain's label.
  Nodes that got such a name from an earlier coordinator keep it, and routes to them are served as before
  (§2.5).

### 9.4 v0.5.18 ↔ v0.5.19

(v0.5.20 to v0.5.22 are v0.5.19 here, on either side; what a gate at v0.5.22 does differently is in §9.5. A
gate at v0.5.21 also refuses an `https` upstream that presents more than four certificates, §3, and an ACME
directory without `https`, §7; neither depends on the coordinator or the daemon.)

Coordinator, client daemon and gate of the two releases work together in every combination, sign-in to `user` routes
included: no field, path, name, cookie or signing context changed, and midway announces no capability and asks for
none.

| Pair | What happens |
|---|---|
| Daemon at v0.5.18, coordinator at v0.5.19 | The daemon gets the gate configuration gzip-encoded: Go's HTTP client has always asked for that and decodes it (§2; [03 §5.9](03-node-api.md)) |
| Daemon at v0.5.19, coordinator at v0.5.18 | The same request; the answer comes plain |
| Gate at v0.5.18, daemon and coordinator at v0.5.19, or the reverse | The gate socket carries the same JSON in both (§3) |

What a gate at v0.5.19 does differently is seen by its visitors and by the applications behind it only:

- a request with more than 64 KiB of headers gets 431, or on HTTP/2 mostly a connection that closes (§7.2), where
  v0.5.18 took up to 1 MiB (`--max-header-bytes` raises it);
- a client that opens more than 100 requests at once on an HTTP/2 connection has to queue them or open another connection;
- a host with less than 1.75 GiB of memory holds fewer than 4096 connections by default, and any host closes connections
  when midway holds more than its memory bound (§7.2). To keep v0.5.18's number, set `--max-conns 4096`;
- an address at its 64 connections (or a site at its 256) gets its next one in more cases, at the cost of a busy
  connection of its own with nothing at an upstream;
- on a `public` route with `compress`, WebAssembly, uncompressed fonts, icons, BMP images and newline-delimited JSON are
  gzip-encoded too, with a weak `ETag` and no `Content-Length` (§7).

### 9.5 v0.5.21 ↔ v0.5.22

Coordinator, client daemon and gate of the two releases work together in every combination: no field, path, name,
cookie, header the gate sets, or signing context changed.

- **Coordinator at v0.5.22, any gate:** a stored route whose `jail` has a duration over 876000h is left out of the
  configuration until it is corrected, and the gate answers its name 404 like any unknown one; `master status` lists
  it as NOT SERVED (§2.2; 13 §13.6.7).
- **Gate at v0.5.22**, seen by the applications behind it: the client headers marked \* in §7 no longer arrive. An
  application that took one of them from a client of its own through the gate has to use another name.
- Seen by visitors: with many answers being compressed at a time, some come plain although the client takes gzip
  (§7.2). A gate over its memory bound closes other connections than one at v0.5.21 does, and those with one request
  or stream last.

### 9.6 v0.5.22 ↔ v0.6.0

Coordinator, client daemon and gate of the two releases work together in every combination: no field, path, name,
cookie, header the gate sets, or signing context changed.

- **Coordinator at v0.6.0, any gate:** at a stop a waiting poll is answered 503 at once (§2.3). An older daemon or gate treats it as
  the failed call it had before.
- **Gate at v0.6.0**, seen by the applications behind it: a request with a body and a method other than POST, PUT or PATCH
  comes with `Connection: close`; no trailers come; an answer with more than 64 KiB of headers is a 502; and idle connections
  stay for 90 s, so an application's own keep-alive time SHOULD be longer.
- Seen by visitors: only who is refused more than 20 times a second waits.

## 10. Open questions

- `GateRoute.extra` is defined but never populated. Its intended keys are unknown.
- (Resolved) Route host matching in `/midway/authorize` is case-sensitive, while midway lowercases incoming `Host`.
  This cannot disagree: route labels pass `validate.Label` (lowercase letters, digits, inner
  hyphens only, `core/model/model.go:726`, `core/validate/validate.go:64-94`) and `gate_domain` passes
  `validate.Domain` (every label lowercase, `core/validate/validate.go:115-132`; `master config set gate_domain`
  lowercases its argument first). A coordinator MUST keep both lowercase. The top-level-domain rule of
  round-9 (`validate.NodeName`, `core/validate/validate.go:32-46`, `core/validate/tld.go`) is for node names
  only: a route label such as `com` or `app` is still a valid `host`, and a gate MUST serve it.
- `midway/doc.go` describes midway as "the inbound reverse proxy and exit node of the new design", but at
  v0.6.0 exit nodes are implemented in the client daemon (05 §12, 13), and nothing in `midway/` forwards
  internet traffic. Whether the exit role will move into midway is not pinned down.
