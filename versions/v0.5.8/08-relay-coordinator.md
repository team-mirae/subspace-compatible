<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 08 — Relays and the coordinator (tranche, enrollment, records, sync, tickets, relay host)

Release: subspace **v0.5.8** (commit f90ed2f). Copyright (c) 2026, Mirae Research.

This document covers everything between a **relay** and the **coordinator**, how the coordinator
puts relays and tickets into node maps, the admin commands that configure relays, and the relay
binary's local state, flags and environment. The node ↔ relay wire protocol is in
`07-relay-protocol.md`.

Sources: `server/coord/{relay,netmap,mesh,enroll,nodeapi,renew,limits,meshtls}.go`,
`server/hostctl/relay.go`, `server/hostctl/commands.go`, `server/db/db.go`, `server/ca/ca.go`,
`core/model/model.go`, `core/policy/policy.go`, `core/validate/validate.go`,
`core/api/{api,coordtls}.go`, `relay/cmd/relay/{main,install}.go`,
`relay/{state,coordclient,engine}/*.go`, `docs/relay.md` (including "v0.5.8 additions"). Tests:
`server/coord/relay_test.go`, `server/hostctl/relay_test.go`, `relay/coordclient/
coordclient_test.go`, `relay/engine/{sync,revoke,serves}_test.go`, `test/relay/upgrade_test.go`.

Changes since v0.2.1 in this chapter: relays authenticate the coordinator by the **pinned mesh
root** only (§4.6); relay sync carries **`revoked_serials`** (§4.3, §7); enrollment shows and
checks a **coordinator fingerprint** (§2.1); relay setting `RELAY_NODE_SHARE` (§9).

**Changed in v0.5.8** (upstream findings #38, #50, #59, #92, #93, #103, #108, W4, W7; `docs/relay.md`
"v0.5.8 additions", `docs/spec.md` §10):

- **`serves` reaches the relay** (§4.3, §7): `RelaySyncResponse.serves` lists the tranche ids
  the relay may carry; the relay refuses (and drops) registrations of nodes whose certificate
  tranche is not listed (`07` §5.3). Up to v0.5.7 `serves` only kept a relay out of other
  tranches' maps.
- **Tickets per relay** (§6.2): maps carry `relay_tickets`, one bundle per relay in the map,
  naming that relay (`Tickets.relay`) and listing only the peers in tranches it serves, next to
  the legacy `tickets` bundle; maps also carry each relay's `serves` as tranche names.
- **Deleted nodes stay denylisted for a map lease** (§6.1): their WireGuard keys are kept as
  tombstones for 24 h after `hyperspace node delete` and sent in every relay's `denylist`.
- **The relay configuration version is a digest** of the configuration (§4.4): the same
  configuration has the same version on every coordinator process; relays compare it for
  equality only. Up to v0.5.7 it was a counter that a restarted coordinator could repeat for a
  different configuration (finding #108).
- **Relay sync wakes when a node's keys expire** (§4.2), not only on store commits; a relay usage
  report no longer wakes any long-poll (§4.5).
- **Node authentication** (§4.1, §4.6, `03-node-api.md`): a renewed node's previous certificate
  stays good until the new one is first used (plus one minute); a certificate good only for
  renewing gets 409; an expired one renews for 30 days; a renewal asked again with the same
  certificate returns the same chain. The pinned coordinator connection is TLS 1.3 only.
- **Relay keys can be extended** (§2.2): `hyperspace node reauthorize <relay>` replaces the
  "delete and enroll again" recovery after 90 days.
- **Relay binary** (§9): `RELAY_REQUIRE_BIND_CHECK` (off by default, `07` §6.1); TCP keep-alive
  45 s/45 s/4 on the coordinator connection; `relay status` shows `serves`; the cap day only moves
  forward (`07` §9).

---

## 1. The relay tranche

### 1.1 Definition (coordinator)

There is exactly one built-in relay tranche per deployment (`server/coord/relay.go:48-96`,
`core/model/model.go:288-300,786-788`):

| Field | Value |
|---|---|
| `name` | `relay` (reserved label; no other tranche may use it) |
| `relay` | `true` |
| `level` | `1000` (`RelayTrancheLevel`, least trusted) |
| `exposed` | `true` |
| `routable`, `gate` | `false` (validation enforces) |
| `subnet4`, `subnet6` | none (validation enforces) |
| `description` | `built-in: relays (docs/relay.md)` (informative) |
| intermediate CA | a tranche intermediate whose name constraint is `relay.<mesh_domain>` |
| SSH CAs | none |

A coordinator MUST create the tranche, its intermediate and the relay ticket key (§5) at
`hyperspace init` (`server/cmd/hyperspace/main.go:166-172`) and, as an **idempotent migration**,
at every coordinator start for stores that predate relays (`server/cmd/hyperspace/main.go:306-310`).
Once the tranche exists, a missing or expiring intermediate is rotated like any other tranche's
(`relay.go:71-73`; see `01-pki.md`).

### 1.2 Consequences (coordinator MUST)

- Relay-tranche nodes are **not mesh peers**: they never appear in any node's `peers`, `inbound`,
  `dns`, `search_domains`; no flow, pinhole or route involves them (`core/policy/policy.go:186-191,341`;
  `server/coord/mesh.go:58-63`).
- A relay-tranche node calling `POST /api/v1/node/sync` gets **403** `{"error":"relays are not
  mesh peers; use /api/v1/relay/sync"}` (`nodeapi.go:178-190`); `BuildNetMap` refuses relays
  (`netmap.go:128-131`). The 403 comes after the checks that precede it for any caller: node
  authentication (401, or since v0.5.8 409 for a certificate good only for renewing, §4.1), the
  per-node rate limit on sync requests (429, since v0.5.7, `03-node-api.md` §3.1), then 409 for
  a changed identity and 400 for a body that does not parse (`nodeapi.go:37,160-175`).
- Relays get no service certificates (`nodeapi.go:467-469`, "relays get no service
  certificates").
- Observations reported by relays are not used as peer candidates (`netmap.go:291-295`).
- A relay's FQDN (its identity) is `<name>.relay.<mesh_domain>` (`netmap.go:31-35`).

### 1.3 The service user `svc-relay`

Every relay node is owned by the user `svc-relay` (`server/db/db.go:138-140`), created on demand
when the first relay enrollment is approved (`relay.go:98-116`):

| Field | Value |
|---|---|
| `username` | `svc-relay` |
| `display_name` | `relay service user (no sign-in)` |
| `status` | `active` |
| `roles` | exactly `["member"]` (never admin; store-enforced, `db.go:713-716`) |
| `enroll_tranches` | contains the relay tranche id (added if missing) |

Store invariants (`db.go:355-357,449-451,717-728,845-847`): `svc-relay` can't have credentials
or register keys (so it can never sign in); it may only have the relay tranche in
`enroll_tranches`, and no other user may; nodes in the relay tranche are owned by `svc-relay` and
`svc-relay` owns nothing else. Suspending `svc-relay` would make every relay inactive (§6).

---

## 2. Relay enrollment

Relays use the ordinary device-code enrollment (`02-enrollment-and-web.md`,
`POST /api/v1/enroll/start` and `/poll`) with these specifics.

### 2.1 Relay side (`relay enroll`, `relay/cmd/relay/main.go:95-185`)

1. `--server` and `--name` are required; `--name` MUST be a valid DNS label (`validate.Label`).
   Since v0.5.7: the optional `--fingerprint F`, "enroll only with the coordinator that has this
   fingerprint" (step 5).
2. Refuses if `<state>/identity.json` already exists ("already enrolled as …").
3. Generates an ECDSA P-256 identity key, plus a **throwaway** X25519 WireGuard key and ML-KEM-768
   key (public halves only are sent; private halves are discarded, since a relay is never a mesh
   peer, but `EnrollStart` requires valid keys).
4. Sends `api.EnrollStart` with: `name`, `tranche: "relay"`, `os` = GOOS, `arch` = GOARCH,
   `client_version` = relay version, `datapath: "relay"`, `wg_public_key` (32 B),
   `mlkem_static` (1184 B), `identity_key` (PKIX DER), `sig` (ASN.1 ECDSA over SHA-256 of
   `SigningBytes()`), with a 20 s timeout.
   This first contact uses the **public web PKI** for `control_host` (system roots plus the
   optional `--ca` file, TLS ≥ 1.2; `coordclient.New`, `relay/coordclient/coordclient.go:59-82`).
5. **Since v0.5.7:** checks the `fingerprint` of the start response before it prints
   anything (`api.CheckShownFingerprint`, `core/api/coordtls.go:69-91,103-113`;
   `relay/cmd/relay/main.go:151-153`; the rule and its vectors are in
   `02-enrollment-and-web.md` §3.7, which binds the relay as it binds the client):
   - a response with no `fingerprint`, or an empty one, is refused:
     `relay: the coordinator sent no fingerprint to compare with the approval page: not enrolling`;
   - with `--fingerprint F`, the response's fingerprint and `F` are compared after each is
     reduced to its hex digits in upper case; if they differ:
     `relay: the coordinator's fingerprint is <received>, not the expected <F>: not enrolling`.

   In both cases the command exits 1 without printing the code, without polling and without
   storing an identity (the coordinator's pending enrollment runs out by itself). Otherwise it
   prints the verification URL and user code and then, always, the line `The approval page
   must show the same coordinator fingerprint:  <fingerprint>`; it polls
   `/api/v1/enroll/poll` every `max(interval,1)` seconds until
   `expires_at`: `202` = pending, transport errors = keep polling, any other non-200 = fail
   (`relay/coordclient/coordclient.go:182-202`). Up to v0.5.6 (new in v0.3.x) the line was
   printed only when the response had a fingerprint, and a response without one was accepted.
6. On success, **new in v0.3.x**, checks the result against the fingerprint it printed
   (`api.CheckEnrollFingerprint`, `core/api/coordtls.go:90-101,115-139`: SHA-256 over
   `"subspace coordinator fingerprint v1\x00" ‖ u32be(len root) ‖ root DER ‖ u32be(len key) ‖
   coordinator key`, first 16 bytes as eight dash-separated groups of four upper-case hex digits)
   and refuses to pin a different root/key (`relay: enrollment: coordinator fingerprint changed
   during enrollment (shown <a>, got <b>): not pinning`); then stores
   `identity.json` (§8) and prints the next step (`hyperspace relay set`). The approver must
   type the user code on the device page (`02-enrollment-and-web.md`).

### 2.2 Coordinator side (`server/coord/enroll.go:152-214,268-379`)

- `StartEnrollment` validates as for any node (label name, `os`/`arch`/`datapath`/
  `client_version` tokens with `datapath: "relay"` allowed (`enroll.go:127-141`), 32-byte WG key,
  ML-KEM-768 key size, P-256 identity key, proof of possession) and answers with the
  coordinator `fingerprint` (a relay since v0.5.7 depends on it, §2.1). **Since v0.5.8** it
  checks only the form of the tranche name (`relay`, or a valid label), not whether the tranche
  exists (finding #85); that is learned at approval.
- `ApproveEnrollment` for the relay tranche (fresh WebAuthn session required, as for all
  approvals):
  - the approving user MUST be an **admin**, else `only admins may approve relay enrollments`;
  - owner = `svc-relay` (ensured);
  - the node name MUST be unique among **all** nodes. Since v0.5.8 a name held by a node that
    the approving admin does not own (any relay among them, since `svc-relay` owns those) gets
    the generic refusal `this enrollment can't be approved: …`; one held by the admin's own node
    gets `a node named "<name>" already exists; …` (`02-enrollment-and-web.md`);
  - no mesh IP is allocated (`mesh_ip4` zero);
  - `key_expires_at = now + 90 days` (exposed-tranche key lifetime, `KeyLifetime`,
    `netmap.go:392-399`);
  - `datapath` is stored as `""` (not `relay`);
  - the node certificate is issued by the relay intermediate for `<name>.relay.<mesh_domain>`,
    and since v0.5.8 only for the identity key the start request proved;
  - a relay record `{node_id, status: "disabled", created_at}` with no endpoints, priority 0 and
    empty serves is inserted in the same transaction.
- The `EnrollResult` is the same as for any node (`node_id`, `fqdn`, `cert_chain`, `root_ca`,
  `coordinator_key`, `key_expires_at`).

**Key expiry (changed in v0.5.8).** A relay node's keys still expire 90 days after enrollment
(only enrollment sets `key_expires_at` by itself). Then its sync gets 403, certificate renewal
fails, it disappears from maps and its certificate serial joins every `revoked_serials`. **Since
v0.5.8** an admin extends it with `hyperspace node reauthorize <relay-name> [-days N]` (N from 1
to 90 for the relay tranche; default 90), which sets `key_expires_at = now + N days`
(`server/hostctl/commands.go:973-1012`); `hyperspace relay show` and `node list` warn from 30
days before. A relay whose certificate expired meanwhile renews by itself within 30 days of the
certificate's end (§4.6); past that, recovery is as before: `hyperspace node delete <name>` plus
a fresh `relay enroll` (after removing `identity.json`). Up to v0.5.7 nothing could extend the
keys, and every relay had to be re-enrolled every 90 days.

---

## 3. Relay records and admin commands

### 3.1 Model (`core/model/model.go:790-840`, table `relay`, keyed by `node_id`)

| JSON name | Type | Meaning |
|---|---|---|
| `node_id` | string | the relay's node (MUST be in the relay tranche; FK to `node`) |
| `priority` | uint32 | lower is tried first by nodes |
| `endpoints` | array of `RelayEndpoint` | where it listens (`null` when none) |
| `serves` | array of tranche ids, omitempty | tranches whose nodes may use it; empty = all (FK to `tranche`). Since v0.5.8 also enforced by the relay itself (§7) |
| `status` | `"active"` \| `"disabled"` | |
| `created_at` | RFC 3339 | |

`RelayEndpoint`: `{"transport":"udp"|"tls","host":string,"port":uint16}`.

Validation (store-enforced, `model.go:820-840`, `db.go:541-550,732-755`):
- status ∈ {active, disabled}; an **active** relay needs ≥ 1 endpoint;
- every endpoint: transport `udp` or `tls`, non-empty host, port ≠ 0;
- every host passes `validate.RelayHost(host, relay_domain)` (`core/validate/validate.go:158-175`):
  an IP literal (any form `netip.ParseAddr` accepts), **or** a valid domain name strictly below
  `relay_domain` (equal to `relay_domain` is refused; names are refused entirely while
  `relay_domain` is unset). No override exists;
- `serves` has no duplicates and never contains the relay tranche;
- the node must be in the relay tranche.

Deleting a node (`hyperspace node delete`) also deletes its relay record and relay usage row,
keeps its unexpired certificates revoked through the `retiredcerts` table (01 §7), and **since
v0.5.8** keeps a non-relay node's WireGuard key denylisted at relays for 24 h (a tombstone, §6.1)
(`server/hostctl/commands.go:248-273`, `RetireNode`, `server/coord/netmap.go:451-477`).

### 3.2 `relay_domain`

Deployment variable `relay_domain` (`validate.go:98-102,142-154`): optional; if set it MUST be a
valid domain, MUST NOT overlap (`Within` either way) `mesh_domain` or `gate_domain`, and MUST NOT
contain `control_host`. It is the **only** deployment variable that can change after init
(`db.go:293-305`).

### 3.3 Host commands (`hyperspace <cmd>`; `server/hostctl/relay.go`)

Positional arguments may precede or follow flags (`hostctl.go:96`). All writes are audited store
commits; every commit to a watched table wakes node and relay long-polls (§4.2).

| Command | Behaviour |
|---|---|
| `relay list` | table `RELAY PRIORITY STATUS SERVES ENDPOINTS DAY EGRESS/CAP USED REGISTRATIONS LAST SEEN`, sorted by priority then name; usage columns from the last report (live if synced since process start, else persisted); `-` / `never` without a report |
| `relay show <name>` | identity, node id, node status, key expiry (since v0.5.8 with a note from 30 days before: `(<n> days left; hyperspace node reauthorize <name>)`, `EXPIRED`), status, priority, serves, one `endpoint:` line each, and the last usage report (incl. `cap reached N times`, relay `version`) |
| `relay set <name> [--priority N] [--serves t1,t2\|all] [--endpoint udp:HOST:PORT]... [--endpoint tls:HOST:PORT]...` | at least one flag required. `--priority` 0..4294967295. `--endpoint` (repeatable) **replaces** the whole endpoint list (duplicates removed); `HOST` lower-cased, trailing dot removed, IPv6 in brackets; port 1..65535; each host checked with `RelayHost`. `--serves` takes tranche **names** (`all` or empty = all; stored as ids). A relay that is **fresh** (disabled with no endpoints, i.e. never configured) becomes **active** when this command sets `--priority` and it ends up with endpoints; a relay an admin disabled stays disabled. Prints `relay <name>: <status>, priority N, serves X, endpoints Y` |
| `relay disable <name>` | status → disabled |
| `relay enable <name>` | status → active; refused if the relay has no endpoints |
| `node reauthorize <name> [-days N]` | **new in v0.5.8**: extends a node's (also a relay's) key expiry (§2.2) |
| `config show` | deployment variables; `relay_domain (not set)` if empty |
| `config set relay_domain <domain>` | lower-cased, trailing dot removed, `Deployment.Check()` applied; refused if any configured relay endpoint name would fall outside the new domain |

Endpoint text form in output: `udp:host:port` / `tls:[v6]:port`, space separated, `-` when none.
Byte units in `relay list` are decimal (`GB` = 10⁹).

**Interop note:** `relay list` shows `cap_bytes = 0` as `unlimited`, but a relay with cap 0
refuses **all** relaying (`07` §9) (`hostctl/relay.go:125-128`).

---

## 4. `POST /api/v1/relay/sync`

Source: `server/coord/relay.go:118-290`, `server/coord/nodeapi.go:44,62-90,150-157`,
`server/coord/renew.go:184-243`, `server/coord/limits.go:33,57,189-199`,
`server/coord/meshtls.go`, `relay/coordclient/coordclient.go`, `relay/engine/sync.go`,
`relay/cmd/relay/main.go:327-376`.

### 4.1 Request

- Method/path: `POST /api/v1/relay/sync` on `https://<control_host>`.
- Server authentication (**new in v0.3.x**, upstream finding #11): an enrolled relay connects to
  `control_host` but sends the TLS SNI `hyperspace.<mesh_domain>` and accepts only a server
  certificate chaining to the mesh root it pinned at enrollment, for that name (§4.6). The
  coordinator serves that name with a mesh-root certificate on the same listener
  (`server/coord/meshtls.go`, `core/api/coordtls.go:16-67`; `01-pki.md`, `03-node-api.md`).
  Since v0.5.8 the relay requires TLS 1.3 on this connection, and the coordinator's listeners
  offer TLS 1.3 only. A coordinator started with `-node-api-mesh-only` answers relay sync (and
  every enrolled-node API call) that did not arrive under that SNI with **421**
  `{"error":"the node API is served only under the mesh certificate (hyperspace.<mesh_domain>);
  update this client"}` (`meshtls.go:98-109`); by default it serves both.
- Auth: **node mTLS** with the relay's node certificate chain, exactly like node endpoints
  (`nodeAuth`, `03-node-api.md` §2.3): the chain must verify to the root and the node must exist.
  **Changed in v0.5.8** (finding #93; `renew.go:132-156,184-243`): the certificate must be the
  node's current one or, until the current one is first used and one minute longer, the
  previous one (the one the last renewal was asked with); a certificate of the node that is good
  for renewing only (current or previous but expired within the last 30 days, superseded, or
  retired) gets **409** `{"error":"this node certificate is expired or superseded; renew the
  node certificate"}`; anything else **401** with `node certificate required` / `node
  certificate not valid` / `node certificate revoked or node deleted`. Up to v0.5.7 only the
  serial issued last was accepted, and anything else got 401. The coordinator's TLS layer lets
  a client certificate expired within 30 days through the handshake for this. **Since v0.5.6**
  relay sync is rate limited per calling node (§4.2 step 1).
- Body: JSON `api.RelaySyncRequest`, at most `MaxRequestBody` = 1 MiB read, and (v0.5.8) the
  body must arrive within 15 s; parsed with plain `json.Unmarshal` (unknown fields ignored).
  `Content-Type: application/json` is sent but not checked.

| JSON name | Type | Required | Meaning |
|---|---|---|---|
| `day` | string | yes | current cap day `YYYY-MM-DD` in the relay's fixed offset. **Since v0.5.6** the coordinator refuses any other non-empty value (§4.2 step 6); an empty or absent `day` is accepted |
| `egress_bytes` | uint64 | yes | bytes counted today (`07` §9) |
| `cap_bytes` | uint64 | yes | configured daily cap (0 = relaying refused) |
| `cap_reached_total` | uint64 | yes | cumulative refused-at-cap frames (never resets) |
| `registrations` | int | yes | live registrations now |
| `version` | string | yes | relay software version (e.g. `v0.5.8`); the coordinator keeps it only if, lower-cased, it is 1–64 characters of `a-z 0-9 . - + _`, else records `""` (`relay.go:258`, `enroll.go:97-116`) |
| `known_version` | uint64 | yes | `version` of the last `RelaySyncResponse` the relay applied; 0 = none since process start |

Example:

```json
{"day":"2026-11-21","egress_bytes":512340,"cap_bytes":1000000000,"cap_reached_total":0,"registrations":3,"version":"v0.5.8","known_version":0}
```

The request is unchanged in v0.5.8.

### 4.2 Processing order (coordinator MUST)

0. Node authentication (§4.1): 401, or (v0.5.8) 409 for a certificate good only for renewing.
1. **Rate limit (since v0.5.6;** `nodeapi.go:44,150-157`, `limits.go:33,57,189-199`**).** Right
   after node authentication, before anything below, the call takes a token from the calling
   node's `relay sync` bucket: 30 at once, then one more every 2 s, per node id, in memory
   (`03-node-api.md` §3.1). A request refused by node authentication takes no token. With none
   left → **429** `{"error":"too many requests; try again in <n>s"}` and the header
   `Retry-After: <n>`, `<n>` = seconds until the next token, rounded up. The body is not read
   and nothing is recorded. The bucket is the caller's whatever its tranche, so a node that is
   not a relay gets this answer too once its tokens are used, instead of the 403 of step 5.
2. If the certificate identity's owner or tranche differs from the store (`strict` false) →
   **409** `{"error":"node identity changed; renew the node certificate"}`.
3. If the ticket key does not exist → **503** `{"error":"relay ticket key not ready"}`.
4. Malformed JSON (or a body that does not arrive within 15 s) → **400**
   `{"error":"malformed request"}`.
5. If the caller is not an **active relay-tranche node** (node exists, in the relay tranche, and
   `Active`: node status `active`, `key_expires_at` in the future, owner active) → **403**
   `{"error":"only active relays may sync as relays"}`. The relay **record** status does not
   matter here (a disabled relay record still syncs, with `enabled:false`).
6. **`day` (since v0.5.6;** `relay.go:259-263`**).** A `day` that is not empty and does not
   parse as a calendar date `YYYY-MM-DD` (Go `time.Parse` with layout `2006-01-02`: four-digit
   year, two-digit month and day, a date that exists) → **400**
   `{"error":"day must be YYYY-MM-DD"}`; nothing is recorded. An empty `day` passes.
7. Record the usage report (§4.5).
8. Long-poll loop (deadline `LongPoll`, default `api.DefaultLongPoll` = 55 s;
   `relay.go:265-290`):
   - compute the relay's configuration (§4.4) from the coordinator's current view of the store
     and of time; if the caller is no longer an active relay → **403**
     `{"error":"relay is no longer active"}`;
   - if its `version ≠ known_version` → **200** with the configuration;
   - else wait for a store commit to a watched table (then recompute), (**v0.5.8**) the next
     instant at which time alone changes what policy allows (a node's keys expire, a pinhole
     ends, a route reaches its review date; `expiredCh`, `server/coord/coord.go:383-418`), the
     deadline (→ **204**, empty body), or the client going away (no response).

Error bodies are `{"error": "<text>"}` with `Content-Type: application/json` (`nodeapi.go:48-56`).

### 4.3 Response (200)

`api.RelaySyncResponse` (`core/api/api.go:422-441`):

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `ticket_key` | string | std base64 of the 32-byte Ed25519 public key | key tickets are signed with |
| `denylist` | array of string | std base64 of 32-byte WireGuard keys, sorted bytewise ascending, no duplicates (v0.5.8); `[]` (never `null`) when empty | keys to refuse (§6.1) |
| `revoked_serials` | array of string, **omitted when empty** (**new in v0.3.x**) | lower-case hex certificate serials (Go `SerialNumber.Text(16)`, no leading zeros), sorted ascending, no duplicates | node certificates to refuse at registration and drop (§6.1, `07` §5.3) |
| `enabled` | bool | | relay record exists and `status == "active"` |
| `serves` | array of string, **omitted when empty** (**new in v0.5.8**) | tranche **ids** (as in node certificates' `OU=tranche=`), sorted ascending | the relay record's `serves`: the tranches whose nodes this relay may carry; absent = all (§7, `07` §5.3) |
| `version` | uint64 | never 0 | version of this configuration (§4.4); compare for equality only |

Example:

```json
{"ticket_key":"Hk3m3l0v2u8Yc3Wq7j1oWvJ0yq0aF8Xk2f0bM9Q4c1E=","denylist":["kq7Cw0n2s6m1xY8b3V9z0aQ4r5t6u7w8y9A0B1C2D3E="],"revoked_serials":["5d1f3a9c0e5d7b2a4c8e6f10b3a7c921"],"enabled":true,"serves":["t2b7k4m9q3x5v6w8y2z4a6c8d0"],"version":12065712933384092417}
```

A v0.2.x relay ignores `revoked_serials`, and a relay up to v0.5.7 ignores `serves` (unknown JSON
fields): it then carries nodes of every tranche that reach it, as before.

### 4.4 Configuration and versions (coordinator)

- Configuration = (ticket public key, enabled, sorted denylist, revoked serials, serves)
  (`relayConfig`, `relay.go:161-200`).
- **Version (changed in v0.5.8, finding #108;** `relayConfigVersion`, `relay.go:202-231`**):**
  the first 8 bytes, as a big-endian uint64, of SHA-256 over

  ```
  field(ticket_key) ‖ field(enabled ? 0x01 : 0x00)
  ‖ u32be(#denylist) ‖ field(key) for each denylist key
  ‖ u32be(#revoked_serials) ‖ field(serial ASCII) for each serial
  ‖ u32be(#serves) ‖ field(tranche id ASCII) for each id
  field(b) = u32be(len(b)) ‖ b
  ```

  in the response's order; a result of 0 becomes 1. The same configuration therefore has the
  same version on every coordinator process and after restarts; another configuration another
  version (up to a 2⁻⁶⁴ collision). Versions are not ordered.
- **Up to v0.5.7** the version was a counter kept in coordinator memory per relay: an FNV-1a 64
  digest over ticket key, enabled, denylist and revoked serials decided whether it changed, and a
  new one was `max(store sequence, 1)` or the previous one plus 1. After a restart it could come
  out equal to what a relay held for an earlier configuration, and that relay was told
  "unchanged" while its denylist was stale.
- `known_version = 0` never equals a current version, so a relay's first sync after starting is
  always answered at once. After a coordinator restart a relay that holds the current
  configuration now gets 204 at the deadline instead of an immediate 200.

A from-scratch coordinator need not reproduce the digest; it MUST ensure `version ≠ 0`, that a
changed configuration gets a version different from any the relay may hold for another
configuration, and that an unchanged one keeps its version. A relay MUST compare versions for
equality only and send back the last one it applied.

Note: revoked serials leave the list when the certificate's `not_after` passes, and a tombstone
leaves the denylist when its 24 h end (§6.1); both change the configuration without a store
commit or a policy expiry, so a waiting relay sees them at the next answer (long-poll deadline or
any wake). A node whose `key_expires_at` passes joins the denylist at once since v0.5.8 (the
long-poll wakes at that instant); up to v0.5.7 that too waited for the next answer.

### 4.5 Usage persistence (coordinator)

`recordRelayUsage` (`relay.go:25-33,135-159`) keeps the latest report per relay in memory with
`last_seen = now`, and writes it to the store table `relayusage` (`db.RelayUsageRow`:
`{"node_id","report":<RelaySyncRequest>,"at"}`, `db.go:142-148,552-559`, actor = the node,
action `relay.usage`) when any of these holds:

- there is no earlier in-memory report for this relay (first report since process start);
- at least `relayUsagePersistEvery` = **1 hour** since the last persist;
- `day` or `cap_reached_total` differs from the relay's **previous report** (the one in
  memory, persisted or not) **and** at least `relayUsagePersistMin` = **1 minute** has passed
  since the last persist (since v0.5.6; up to v0.5.5 such a difference was written at
  once, whatever the time since the last persist).

Persist failures are logged and ignored (the attempt still counts as the last persist).
`RelayUsages` merges persisted rows with the live in-memory reports (live wins) for
`relay list`/`show`.

*(Informative.)* Because the comparison is with the previous report and not with the stored
row, a new day or a newly reached cap reported less than a minute after a persist is not
written by a later, unchanged report either: the row then lags until the hourly write, or
until `day` or `cap_reached_total` changes again. The live report is what `relay list` and
`relay show` print, so the lag shows only after a coordinator restart.

**Interop note:** each persist is a store commit. **Up to v0.5.6** it bumped the global map
version and every node received a new network map (with new tickets, causing all clients to
re-register with all relays, `07` §11.2). **In v0.5.7** the commit still woke every waiting
node sync, which then found nothing changed for it and sent nothing (`03-node-api.md` §5.9).
**Since v0.5.8** the `relayusage` table is *unwatched* (`db.go:552-559`): its commits advance
the store sequence but wake no node, relay or gate long-poll at all. A relay refusing frames at
its cap, or at any node's daily share (`07` §8.4), changes `cap_reached_total` between syncs and
triggers a persist on its syncs: since v0.5.6 at most one a minute per relay.

### 4.6 Relay client behaviour (`relay/engine/sync.go`, `relay/cmd/relay/main.go:251-376`)

- HTTP client (**changed in v0.3.x**, `coordclient.NewPinned`,
  `relay/coordclient/coordclient.go:84-120`; `core/api/coordtls.go:46-67`): dials
  `identity.json`'s `server` URL (`https://<control_host>`) with **TLS 1.3** (since v0.5.8; TLS
  ≥ 1.2 before), **SNI and verified name `hyperspace.<mesh_domain>`**, and the pinned `root_ca` as
  the **only** trusted root (system roots and the `--ca` file are not used after enrollment).
  `<mesh_domain>` is the single permitted DNS domain of the pinned root's name constraints; a
  root without exactly one is refused and the relay does not start. Client certificate = current
  relay identity, read at each **new** handshake; a connection keeps the certificate it was
  opened with, which is why the relay reconnects after a renewal (below). HTTP/2 attempted; idle
  pooled connections kept 90 s; (**v0.5.8**) TCP keep-alive probes after 45 s idle, every 45 s, 4
  probes (Go's default would probe every 15 s); dial timeout 30 s; response-header timeout
  `DefaultLongPoll + 15 s` = 70 s; overall timeout `+20 s` = 75 s; responses read up to 4 MiB
  (`coordclient.go:97-120,141`).
- A relay MUST NOT authenticate the coordinator by the public web PKI after enrollment: the ticket
  key, denylist, revoked serials, `serves` and renewed certificates all arrive over this channel.
- Loop:
  - **204** → poll again immediately (backoff reset to 5 s);
  - **200** → apply (§7); wait `30 s − elapsed` (`SyncInterval`) if nothing changed, **1 s** if
    the configuration changed; cache the configuration to `config.json`;
  - **409** → renew the certificate (`POST /api/v1/node/renew`) and retry once in the same attempt
    (since v0.5.8 a v0.5.8 coordinator also answers 409 for a certificate good only for renewing,
    §4.1, which this handles the same way);
  - **401** (since v0.5.7, `relay/cmd/relay/main.go:339-345`), from the first request or
    from the retry after a 409 → open new connections (`Reconnect`, below) and repeat the sync
    **once** in the same attempt; a second 401 is an error like any other;
  - any other error (403, 400, 429, 503, transport) → keep serving on the cached configuration,
    back off 5 s, doubling to 60 s. A **429** from the rate limit of §4.2 is such an error: the
    relay does not read `Retry-After`, logs `coordinator sync failed; serving on cached
    configuration` once, and its first retry, 5 s later, finds a token (one is due every 2 s).
    This loop (`relay/engine/sync.go`) has not changed since v0.2.0. A relay that syncs as the
    loop does stays far below the limit: one request per long-poll, or 1 s after a changed
    configuration.
- The relay MUST keep forwarding on its cached configuration while the coordinator is unreachable
  or refusing (tickets still expire, bounding the damage).
- After a successful renewal a relay MUST make its next coordinator request on a **new** TLS
  connection presenting the new chain. A v0.5.8 coordinator keeps accepting the previous
  certificate until the new one is first used (and one minute longer) or the previous one
  expires (§4.1); a coordinator up to v0.5.7 retired the old serial at once (`03` §7 step 5) and
  answered 401 on any connection still authenticated with it. A relay MUST NOT count on the old
  connection going idle: a relay that long-polls back to back keeps its HTTP/2 connection busy
  for good.
- **Since v0.5.7 the relay does this** (`Client.Reconnect`,
  `relay/coordclient/coordclient.go:30-57,106-116`; `relay/cmd/relay/main.go:295-320`; test
  `TestReconnectPresentsTheNewCertificate`, `relay/coordclient/coordclient_test.go:169-217`).
  Once a renewal has succeeded, the new chain has been saved to `identity.json` and installed for
  the relay's own listener, the relay replaces its HTTP client by one with no connections and
  closes the idle connections of the old one. Every later request, sync or renewal, opens a new
  connection, whose handshake presents the certificate current at that moment. A request in
  flight when the renewal happens (normally the sync long-poll, when the renewal comes from the
  hourly check) ends on the old connection: the coordinator authenticated it when it arrived and
  answers it as usual. The same `Reconnect` runs when a relay sync is answered 401 (the Loop
  above), which covers a connection that outlived its certificate for another reason.
- **A relay whose certificate expired** (switched off for more than its remaining lifetime):
  with a v0.5.8 coordinator its renewal at start (§9) succeeds for up to 30 days after the
  certificate's end, because the coordinator lets such a certificate through the handshake and
  renews it (§4.1), and the relay recovers by itself. With a coordinator up to v0.5.7 the
  handshake fails and the relay must be enrolled again. Meanwhile nodes refuse its listener
  certificate.

**Interop note (relays up to v0.5.6, after a renewal).** Every relay from v0.2.0 to v0.5.6 lacks
the reconnect. Its HTTP client keeps the HTTP/2 connection the renewal itself was made on, and
the client certificate is chosen only at handshake time, so every later sync and renewal on that
connection presents the retired certificate. Because such a relay long-polls back to back, its
sync back-off never exceeds 60 s and idle connections are kept 90 s (coordinator `IdleTimeout`
2 min), the connection is never retired.

- **With a coordinator up to v0.5.7** every request gets **401** `node certificate revoked or
  node deleted` from the first renewal on (about 4 days after its certificate was issued:
  certificates live 7 days and are renewed with fewer than 3 left), and the 409 path's
  immediate retry fails the same way, until the process restarts or the connection breaks for
  another reason (coordinator restart, network error). Upstream found this on a relay in service
  (commit cba7954).
- **With a v0.5.8 coordinator** (derived from the code, not exercised by a test) the previous
  certificate stays good until it expires, because the new one never reaches the coordinator:
  syncs keep working for up to 3 days after the renewal. When the old certificate expires,
  every sync gets 409; the relay renews on the same connection with the expired certificate,
  which the coordinator answers with the same chain it issued before (a renewal asked again with
  the same certificate), saves it, retries the sync on the same connection and gets 409 again.
  The relay then loses coordinator contact as before, only later.

Either way it keeps forwarding on the cached configuration (including the cached revoked
serials): the denylist, revoked serials and `enabled` no longer reach it, its usage is no longer
reported, and nodes accept its listener certificate (the renewed one) only until that expires.
It is the relay's fault, not the coordinator's: **a relay up to v0.5.6 has to be restarted after
each renewal, or replaced by v0.5.7 or later.** A coordinator answers a renewal that is not due
(more than half the 7-day lifetime left, same identity and name) with **429** and `Retry-After`,
which does not affect relays (they renew with fewer than 3 days left), and rate limits renewals
to 3 per hour per node. A replacement coordinator MAY close the connection after answering a
successful renewal (HTTP/2 GOAWAY or `Connection: close`) so such relays recover; it MUST NOT
accept a certificate the node does not hold any more beyond what §4.1 allows.

**Interop note:** a relay whose **node** was disabled or quarantined gets 403 and keeps forwarding
on its cached configuration (until registrations' tickets expire), but nodes stop receiving it in
their maps and its certificate serial is in every node's `revoked_serials`. To stop a relay from
forwarding at once, use `hyperspace relay disable` (sent as `enabled:false`).

**Interop note (mixed versions):**
- A **v0.5.8 relay with a v0.2.x coordinator** cannot sync or renew at all: the v0.2.x
  coordinator has no mesh-root certificate for `hyperspace.<mesh_domain>`, so every TLS handshake
  fails. The relay keeps forwarding on its cached configuration until its certificate expires
  (≤ 7 days), after which nodes refuse it. Upgrade the coordinator before the relays. Such a relay
  cannot enroll with such a coordinator either: it sends no fingerprint (§2.1).
- A **v0.2.x relay with a v0.5.8 coordinator** syncs (SNI `control_host`, public certificate)
  unless the coordinator runs with `-node-api-mesh-only`, in which case every sync and renewal
  gets 421 and the relay serves on its cache until its certificate expires. It ignores
  `revoked_serials` and `serves`. Its relayproto (version 1) does not interoperate with v0.3.x
  clients anyway (`07` §13).

Note: docs/relay.md says "relay/sync every 30 s (long-poll)"; the relay long-polls back to back
and uses the 30 s pacing only when the coordinator answers 200 without a change.

---

## 5. Relay ticket key lifecycle

- **Creation:** an Ed25519 key with purpose `relay-ticket`, no tranche, stored in the `key`
  table, its 32-byte seed sealed with the KEK (like the route-assertion key), created by
  `EnsureRelay` at init or at the first start of a coordinator that has none (`relay.go:52-65`,
  `server/ca/ca.go:56-58,99-109,299-304,558-575`).
- **Use:** the coordinator signs each node's ticket bundles (the legacy one and, since v0.5.8,
  one per relay, §6.2) when a map is sent, and sends the public key in every relay sync response.
  If the key is missing, maps carry no tickets and relay sync returns 503.
- **Signature:** `sig = Ed25519(ticket_key, payload)` over the raw JSON bytes of `api.Tickets`
  (Go `json.Marshal` field order `src_node, src_key, dsts, issued, expires, relay`; `relay`
  omitted when empty), no context string.
- **Rotation:** v0.5.8 has **no rotation command or schedule**; the key lives forever. Relays pin
  whatever 32-byte key the latest sync returns and record when it first appeared
  (`ticket_key_since`). If the key ever changed, registrations made with the old key stay until
  expiry, new registrations need maps signed with the new key, and relays refuse old-key tickets
  (`bad ticket signature`). There is no overlap window.

---

## 6. Denylist, relays and tickets in node maps

### 6.1 Denylist and revoked serials (`relayConfig`, `relay.go:161-200`)

The denylist sent to every relay is, sorted bytewise and without duplicates:

- the WireGuard public keys of all nodes that are **not Active and not in the relay tranche**. Not
  Active = node status ≠ `active` (disabled, quarantined, …), or `key_expires_at ≤ now`, or owner
  not `active` (e.g. suspended) (`core/policy/policy.go:144-156`). Relay nodes are never
  denylisted (their WireGuard keys are throwaway);
- **new in v0.5.8** (finding #50): the WireGuard keys of nodes **deleted** less than 24 h ago
  (`NetMapLeaseValid`), unless a current node holds the same key. `hyperspace node delete`
  writes a tombstone `{node_id, node_name, wg_pubkey, deleted_at, until = deleted_at + 24 h}`
  for every deleted node that is not a relay (`RetireNode`, `server/coord/netmap.go:451-477`;
  table `tombstone`, `server/db/db.go:160-171,566-575`); tombstones whose end has passed are
  left out of the coordinator's view (`server/coord/mesh.go:78-83`) and deleted at the next node
  deletion (test `TestDeletedNodeDeniedAtRelays`). Up to v0.5.7 a
  deleted node was in no snapshot, so nothing named its key: the tickets it was last issued
  stayed good at every relay until they expired (up to 24 h).

Changes reach waiting relays within moments (the long-poll wakes on the commit, or since v0.5.8
at the instant a node's keys expire; test `TestRelaySync`). A tombstone that runs out is
reflected at the next sync answer (≤ 55 s plus pacing).

`revoked_serials` (**new in v0.3.x**) is the same list the network map carries
(`revokedSerials`, `server/coord/netmap.go:412-449`; `04-netmap-and-policy.md`): for every node
that is not Active (relays included), its node certificates and the serials of its unexpired
service certificates; plus, for every node, the serials of certificates retired before expiry
(issued for an owner, tranche or name the node no longer has) that have not yet expired; plus
(new in v0.4.0) the unexpired certificates of deleted nodes (`retiredcerts`); sorted, duplicates
removed. Serials are `SerialNumber.Text(16)` (lower-case hex). A relay matches them against the
serial of the client certificate a registration was made with (`07` §5.3, §5.5). Certificates
superseded by an ordinary renewal are **not** listed (the coordinator tells current from
previous certificates only for its own API, §4.1); a renewal after a rename does list them (new
in v0.4.1, 03 §7). Since v0.5.8 every node certificate issued is on record until it expires,
and demotion, transfer, rename and deletion revoke all of them (`03-node-api.md`).

### 6.2 Relays and tickets in `NetMap` (`netmap.go:71-115,153-159,233-272`)

For a node that is **Active** (otherwise the map is quarantined: no peers, **no relays, no
tickets**):

- `relays` = relay records with `status == "active"` whose node is Active, and whose `serves` is
  empty or contains the receiving node's tranche id; sorted by `priority` ascending, then `name`
  ascending. Each entry (`api.Relay`, `core/api/api.go:315-327`): `{"name": node name,
  "node_id", "identity": "<name>.relay.<mesh_domain>", "priority", "endpoints":
  [{"transport","host","port"}...], "serves": [tranche names]}`. **`serves` is new in v0.5.8**:
  the relay record's `serves` as tranche **names**, sorted, omitted when empty (= all). Clients
  use it to pick a relay per peer (`07` §11.4). `relays` is omitted (`omitempty`) when empty.
- `tickets` (legacy bundle) = `SignedTickets` over `Tickets{src_node: self id, src_key: self WG
  key, dsts: the WG keys of exactly the peers in this map (in peer order; includes reply-only
  peers), issued: now, expires: the map's lease_expires (= issued + 24 h, NetMapLeaseValid)}`,
  with no `relay` field. `dsts` is `[]` when there are no peers; the bundle is present whenever
  the ticket key exists (even with no relays). Relays and clients up to v0.5.7 use it, and
  coordinators keep sending it while any may remain (`core/api/api.go:302-313`).
- **`relay_tickets` (new in v0.5.8**, findings #38, #103**)** = an object keyed by relay
  **name**, one entry for each relay in `relays`: `SignedTickets` over the same `Tickets` with
  `relay` = that relay's **node id** and `dsts` = the keys of the peers (in peer order) whose
  tranche that relay serves (all peers when its `serves` is empty). A relay shown this bundle
  learns only the peers it may carry, and the bundle is refused at any other relay (`07` §5.3
  check 3a). Omitted when there are no relays.

  Example (signatures abbreviated):

  ```json
  "relay_tickets":{"aws":{"payload":"eyJzcmNfbm9kZSI6…LCJyZWxheSI6InEzdjd4Mms2bTRuNXA2cjdzMnQzdTJ3M3h5In0=","sig":"…"}}
  ```

- Bundles are signed only for a map that is sent. **Since v0.5.7** a map that changes nothing for
  a node is not sent (`03-node-api.md` §5.9), so a node gets new tickets with every change to its
  own map and, because the coordinator sends the map again when the lease the node holds is half
  over, at least every 12 hours while it syncs. The signed bytes are left out of the comparison
  that decides whether a map changed; **since v0.5.8** what the bundles *say* (the legacy `dsts`,
  and per relay its node id and `dsts`) is part of it (`mapDigest`, `server/coord/limits.go:138-163`),
  so a change of a relay's `serves` sends new bundles even when the peer list is the same.
- Clients MUST hand a bundle to the relay protocol unchanged (`07` §5.2) and MUST NOT use relays or
  tickets from a quarantined or lease-expired map (`client/daemon/apply.go:220,382-386`).
- The map's `revoked_serials` also lists revoked **relay** certificates; clients refuse a relay
  whose certificate serial is listed (`07` §5.1).

The coordinator does not know or filter by relay software version: a v0.2.x relay and a v0.3.x
relay are listed alike, although each can serve only clients of its own relayproto version
(`07` §13).

`serves` is enforced by the coordinator here (which relays a node sees, and which peers each
relay's bundle names) and, **since v0.5.8**, by the relay itself (§7, `07` §5.3). Up to v0.5.7
only here, so a node of another tranche that learned a relay's address and held a legacy bundle
could still register there.

Example `relays` entry:

```json
{"name":"aws","node_id":"q3v7x2k6m4n5p6r7s2t3u2w3xy","identity":"aws.relay.mesh.example.net","priority":10,
 "endpoints":[{"transport":"udp","host":"aws.relay.example.net","port":41900},
              {"transport":"tls","host":"aws.relay.example.net","port":443}],
 "serves":["office","servers"]}
```

---

## 7. Applying a sync response (relay MUST)

`engine.Apply` (`relay/engine/engine.go:317-378`):

1. If `ticket_key` is exactly 32 bytes and differs from the current key, install it and set
   `ticket_key_since = now`; a key of any other length is ignored (the old one is kept).
2. Set `enabled`.
3. Replace the denylist with the 32-byte entries (others ignored).
4. Replace the revoked-serial set with `revoked_serials` (lower-cased; an absent field means
   none) (**new in v0.3.x**).
5. Replace the served-tranche set with `serves` (an absent field means all) (**new in v0.5.8**).
6. **Immediately drop** every registration whose key is now denylisted, whose client
   certificate serial is now revoked, or (v0.5.8) whose client certificate's tranche id is not
   served (closing its TLS connection) (tests `TestRevokedCertificates`,
   `relay/engine/serves_test.go`).
7. Remember `version` as `known_version` for the next request.
8. Report "changed" iff the cached form (`config.json` content without `synced_at`, now including
   `revoked_serials` and `serves`) changed.

The cached configuration (`config.json`, §8) is loaded at start, so revocations and `serves`
survive a relay restart while the coordinator is unreachable (`engine.go:279`).

Effects of the configuration: `enabled:false` → Data refused with `Denied` (registrations and Echo
still work); no ticket key → registrations refused; `serves` non-empty → registrations of nodes in
other tranches refused with `this relay doesn't serve the node's tranche` (`07` §5.3).

---

## 8. Relay state directory

Default `/var/lib/relay` (`relay/state/state.go:29-30`), overridable by `--state` or
`RELAY_STATE`. Directory mode 0700, files 0600, every write atomic: temp file `.<name>.*` in the
directory, fsync, rename, directory fsync (`state.go:141-200`). JSON, two-space indented, trailing
newline.

| File | Written by | Content |
|---|---|---|
| `identity.json` | `relay enroll`, certificate renewal | `server` (coordinator URL), `ca_file` (omitempty; used only by `relay enroll` since v0.3.x), `name`, `node_id`, `fqdn`, `identity_key` (base64 PKCS#8 ECDSA P-256), `cert_chain` (array of base64 DER: leaf, intermediate), `root_ca` (base64 DER, pinned at enrollment; since v0.3.x also the only root trusted for the coordinator), `coordinator_key` (base64), `enrolled_at` |
| `usage.json` | `relay serve` (every 5 s if changed, at exit) | `day`, `bytes`, `cap_reached_total` (`07` §9) |
| `config.json` | `relay serve`, after each 200 sync | `ticket_key` (omitempty), `ticket_key_since` (omitzero), `denylist` (omitempty), `revoked_serials` (omitempty), `serves` (omitempty, **new in v0.5.8**: tranche ids), `enabled`, `synced_at` (omitzero) (`state.go:98-106`) |
| `status.json` | `relay serve`, every 5 s and at exit | informative, for `relay status` (below) |

On start, `relay serve` loads `identity.json` (required: "not enrolled: run relay enroll …"),
`usage.json` and `config.json` (both optional) and serves at once on the cached configuration.

`status.json` (informative; `state.go:108-139`): `written`, `version`, `name`, `fqdn`, `udp`,
`tls`, `day`, `relay_egress_bytes_today`, `relay_egress_cap_bytes`, `relay_cap_reached_total`,
`enabled`, `ticket_key_known`, `ticket_key_since`, `denylisted` (count), `serves` (omitempty,
v0.5.8), `last_sync_attempt`, `last_sync_ok`, `last_sync_error`, `cert_not_after`,
`registrations` (array of `{node_id, key (base64 WG key), udp, last_seen, expires}`, sorted by
node id).

---

## 9. Relay binary: commands, flags, environment, service

`relay <command>` (`relay/cmd/relay/main.go:43-84`); errors print `relay: <err>` and exit 1;
usage errors exit 2.

| Command | Flags (env default) | Notes |
|---|---|---|
| `enroll` | `--server URL` (required), `--name NAME` (required), `--state DIR` (`RELAY_STATE`, else `/var/lib/relay`), `--ca FILE` (extra PEM CA for the control host's TLS cert), `--fingerprint F` (since v0.5.7: enroll only with the coordinator that has this fingerprint; any spelling with the same 32 hex digits) | §2.1. Since v0.5.7 it fails if the coordinator sends no fingerprint |
| `serve` | `--state DIR` (`RELAY_STATE`), `--udp ADDR` (`RELAY_UDP`, else `:41900`), `--tls ADDR` (`RELAY_TLS`, else `:443`) | env `RELAY_DAILY_CAP` (default `1GB`), `RELAY_NODE_SHARE` (default `25%`; `07` §9), `RELAY_DAY_UTC_OFFSET` (default `+09:00`), `RELAY_REQUIRE_BIND_CHECK` (**new in v0.5.8**, default `false`, any `strconv.ParseBool` value; `07` §6.1); stops on SIGINT/SIGTERM; refuses to start on a bad value |
| `status` | `--state DIR`, `--json` | reads `status.json`; "status is stale" if older than 30 s; since v0.5.8 prints `serves:        nodes of <n> tranches only (<ids>)` when the relay has a `serves` list (`main.go:476-478`); ends with Prometheus-style lines `relay_egress_bytes_today N`, `relay_egress_cap_bytes N`, `relay_cap_reached_total N`, `relay_registrations N` |
| `install` | `--bin PATH` (default `/usr/local/bin/relay`), `--state DIR` (default `/var/lib/relay`) | Linux + root only; needs an existing system user `relay`; copies itself to `--bin`, writes `/etc/relay/relay.env` (if absent) and `/etc/systemd/system/relay.service`, chowns the state dir to `relay`, `systemctl daemon-reload` + `enable`; restarts the service if already enrolled |
| `version` / `--version` | | prints `relay <version>` |

An environment variable set to the empty string counts as unset (`envOr`, `main.go:86-91`).

`serve` runtime duties (`relay/cmd/relay/main.go:196-430`):
- UDP and TCP listeners; closing a listener stops the process. **Since v0.5.8** other errors from
  accepting a TCP connection or reading a UDP datagram no longer do: the relay pauses briefly and
  goes on (`07` §5.1).
- Maintenance every 5 s (sweep expired registrations, flush usage), status file every 5 s.
- Coordinator sync loop (§4.6).
- **Certificate renewal:** checked at start and hourly; renews via `POST /api/v1/node/renew` with
  the same identity key when fewer than **3 days** remain (node certificates live 7 days), and on
  a 409 from relay sync (`main.go:377-396`). The new chain is saved to `identity.json` (FQDN
  updated from the leaf's first DNS SAN) and used for new TLS handshakes on both the relay
  listener and the coordinator client; since v0.5.7 the coordinator client then drops its
  connections, so the next request makes such a handshake (§4.6). The relay listener presents the
  new certificate only to clients that name it by SNI (`07` §5.1).

Systemd unit (informative; `install.go:29-80`): `User=relay`, `EnvironmentFile=-/etc/relay/relay.env`,
`Environment=RELAY_STATE=<dir>`, `ExecStart=<bin> serve`, `Restart=always`, `RestartSec=2`,
`AmbientCapabilities=CAP_NET_BIND_SERVICE` (TLS on 443), `ProtectSystem=strict`,
`ReadWritePaths=<dir>`, plus standard hardening. The env file written by `install`
(`install.go:82-95`; it does not set `RELAY_NODE_SHARE`, so the 25 % default applies; **since
v0.5.8** it carries `RELAY_REQUIRE_BIND_CHECK` commented out, with comments):

```
# relay serve settings (docs/relay.md). Restart after editing:
#   systemctl restart relay
# Daily egress cap (1GB = 10^9 bytes; 0 refuses all relaying).
RELAY_DAILY_CAP=1GB
# The cap day's fixed UTC offset (the counter resets at 00:00 here).
RELAY_DAY_UTC_OFFSET=+09:00
RELAY_UDP=:41900
RELAY_TLS=:443
# Once no node older than v0.5.8 is left: deliver over UDP only to
# addresses a node has confirmed it receives at (older nodes can't, and
# would be served over their TLS connection only).
#RELAY_REQUIRE_BIND_CHECK=true
```

An existing `/etc/relay/relay.env` is not rewritten by `install`, so an upgraded relay keeps its
old file without the commented line.

Deployment (informative; `deploy/aws/relay.yaml`): the host firewall must admit UDP on the relay
UDP port (default 41900) and TCP on the TLS port (default 443) from anywhere. Since v0.5.8 the
AWS templates also alarm on the relay's outbound bytes and on surplus CPU credit charges
(`docs/spec.md` §10, "AWS").

---

## 10. Compatibility

- Coordinator migration: a v0.5.8 coordinator started on a store created by v0.1.x creates the
  relay tranche, its intermediate and the ticket key on start (idempotent,
  `server/cmd/hyperspace/main.go:306-310`; test `TestRelayMigration`). Tranche rows written before
  milestone 8 may carry an obsolete `may_relay_for` field; it is ignored on load and dropped on
  the next write (`model.go:283-285`). Since v0.5.8 the store has new tables (`tombstone` and
  others): a v0.5.7 coordinator refuses a store written by v0.5.8, so rolling back means restoring
  a backup from before the upgrade (`docs/spec.md` §10).
- v0.1.x clients ignore `relays`/`tickets` in maps; relays never see them. A v0.1.x coordinator
  has no relay sync endpoint (a current relay pointed at it fails the pinned TLS handshake anyway,
  §4.6, and never learns a ticket key, so it refuses all registrations).
- v0.2.x coordinator ↔ v0.5.8 relay, v0.5.8 coordinator ↔ v0.2.x relay: §4.6 interop note. The
  relay sync request is otherwise unchanged; the response gained `revoked_serials` (v0.3.x) and
  `serves` (v0.5.8).
- v0.2.x relays and v0.3.x relays can be listed in the same maps but each serves only clients of
  its own relayproto version (`07` §13); the coordinator cannot tell them apart.
- **v0.5.8 coordinator ↔ relays up to v0.5.7:** works. Such a relay ignores `serves` (it carries
  nodes of every tranche that reach it, as before; the coordinator still keeps it out of other
  tranches' maps and its per-relay bundles out of their reach) and the `relay` field of
  per-relay bundles (it accepts any bundle); it compares the digest version for equality, as it
  compared the counter; it gets the tombstones in its denylist like any key. A relay up to v0.5.6
  still loses the coordinator after a renewal, later than before (§4.6). Relays up to v0.5.5 send a
  `day` their own clock formatted as a date, sync about once a minute, and treat a 429 as any
  error.
- **v0.5.8 relay ↔ coordinators from v0.3.3 to v0.5.7:** works. The coordinator sends no
  `serves` (the relay serves every tranche) and no per-relay bundles (nodes register with the
  legacy bundle, which names no relay); versions are counters, which the relay echoes. The relay
  requires TLS 1.3 to the coordinator, which every coordinator since v0.3.x offers (Go's
  default). Such coordinators send the fingerprint `relay enroll` requires (the v0.3.3 snapshot
  already does; v0.2.x does not, and v0.3.0 – v0.3.2 were not examined). A relay whose certificate
  expired cannot renew with them (§4.6).
- Neither has to be upgraded first. Upgrading the coordinator gains relays `serves` enforcement and
  tombstones only once the relays are v0.5.8 too.

---

## 11. Interop notes and docs/code differences (summary)

- **Interop note:** relay nodes' keys expire 90 days after enrollment; since v0.5.8
  `hyperspace node reauthorize` extends them (§2.2), up to v0.5.7 only re-enrollment helped.
- **Interop note:** up to v0.5.6 every relay usage persist sent every node a new map (§4.5);
  since v0.5.6 at most one a minute per relay; since v0.5.7 none is sent, and since v0.5.8 such
  a commit wakes no long-poll at all.
- **Interop note:** since v0.5.6 relay sync answers 429 past 30 calls at once and one per 2 s,
  and 400 for a `day` that is not a date (§4.2); since v0.5.8 it answers 409 for a certificate
  good only for renewing (§4.1).
- **Interop note:** disabling a relay's node (vs. its relay record) doesn't stop forwarding on the
  cached configuration (§4.6), although its certificate serial is then in every node's
  `revoked_serials`, so clients since v0.3.x stop connecting to it.
- **Interop note:** `relay list` shows cap 0 as `unlimited` (§3.3).
- **Interop note:** after a certificate renewal every relay up to v0.5.6 keeps using its
  pooled coordinator connection with the retired certificate: up to v0.5.7 coordinators answer
  401 at once, a v0.5.8 coordinator 409 once the old certificate expires, until the relay is
  restarted (§4.6). Fixed in v0.5.7, in the relay.
- **Interop note:** a relay since v0.5.7 cannot reach a v0.2.x coordinator (pinned mesh TLS,
  §4.6) nor enroll with one (no fingerprint, §2.1); upgrade the coordinator first.
- **Interop note:** `relay enroll` fails against a coordinator whose `enroll/start` answer has no
  `fingerprint`; a from-scratch coordinator MUST send it (`02-enrollment-and-web.md` §3.7).
- **Interop note (v0.5.8):** `serves` is enforced by v0.5.8 relays only; with older relays a node
  of an unserved tranche that knows the relay's address can still register there with a legacy
  bundle (§6.2). The relay configuration version is a digest: relays MUST compare it for equality
  only (§4.4).
- docs/relay.md vs v0.5.8: the base section still says of relay sync "active relay-tranche node
  only; others get 403" and "persisted at most hourly, or at once on a new day / new cap hit";
  any caller can get 429 first (since v0.5.6) or 409 (v0.5.8), a `day` that is not a date gets
  400, and "at once" is at most once a minute (§4.2, §4.5); sync pacing (§4.6); usage flush 5 s
  (doc: "at least every 10 s"); `relay install` also accepts `--state` (not in usage text). The
  base section's "the relay sync `Version` grows whenever ticket key, denylist or enabled change"
  is wrong twice over since v0.5.8: the version is a digest that does not grow, and it also
  covers `revoked_serials` and `serves`; the "v0.5.8 additions" section says so correctly ("compare
  for equality only"). The additions say the denylist "includes the keys of deleted nodes for 24
  hours"; the code leaves out a key a current node holds again (§6.1). Neither section mentions
  the reconnect after a renewal or the retry on 401 (§4.6).
- `relay enroll --fingerprint` is in `docs/spec.md` (the "First contact" paragraph) but not in the
  relay's own usage text, which still lists `[--state DIR] [--ca FILE]` only
  (`relay/cmd/relay/main.go:46`).
- The comment on `ErrNoFingerprint` says "Every coordinator since v0.5.0 sends one"
  (`core/api/coordtls.go:69-70`). Coordinators have sent `fingerprint` for longer: the v0.3.3
  snapshot (`b5a5b7a`) already fills it in the `enroll/start` answer; v0.2.1 (`0193685`) does
  not. The refusal therefore shuts out coordinators before v0.3.x, not v0.3.3 – v0.4.x.
- The comment on `relayUsagePersistEvery` still says each write "re-sends every map"
  (`server/coord/relay.go:25-28`); since v0.5.7 it re-sends none, and since v0.5.8 it wakes no
  long-poll (§4.5).

## 12. Open questions

- Ticket key rotation procedure is undefined in v0.5.8 (§5).
- The 401 retry of §4.6 exists for relay sync only. A renewal (`POST /api/v1/node/renew`)
  answered 401 is not repeated on a new connection (`relay/cmd/relay/main.go:295-299`); it is
  the next sync's 401 that makes the relay reconnect. (Up to v0.5.7, if the coordinator issued a
  certificate whose answer never reached the relay, the relay held only a retired certificate and
  had to be enrolled again; since v0.5.8 the coordinator keeps accepting that certificate until
  the new one is used and answers the repeated renewal with the same chain, `03-node-api.md`.)
- `revoked_serials` drops a registration only if the relay's **current** registration for that
  WireGuard key was made with the revoked certificate; tickets (signed per map, 24 h) are not
  tied to a certificate serial, so a node can re-register with a new, valid certificate and the
  same tickets. This is consistent (the node is then active again), but it means the serial list
  is not a substitute for the denylist.
- A relay that is renamed (`hyperspace node rename`) keeps its node id, so its per-relay bundles
  (keyed by name in the map, naming the node id inside) stay valid at it; whether clients then
  restart the relay object is decided by the changed name and identity (`07` §11.2). Not
  exercised by a test.
