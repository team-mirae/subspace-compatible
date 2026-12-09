<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 08 — Relays and the coordinator (tranche, enrollment, records, sync, tickets, relay host)

Release: subspace **v0.5.7** (commit a622154). Copyright (c) 2026, Mirae Research.

This document covers everything between a **relay** and the **coordinator**, how the coordinator
puts relays and tickets into node maps, the admin commands that configure relays, and the relay
binary's local state, flags and environment. The node ↔ relay wire protocol is in
`07-relay-protocol.md`.

Sources: `server/coord/{relay,netmap,enroll,nodeapi,meshtls}.go`, `server/hostctl/relay.go`,
`server/hostctl/commands.go`, `server/db/db.go`, `server/ca/ca.go`, `core/model/model.go`,
`core/policy/policy.go`, `core/validate/validate.go`, `core/api/{api,coordtls}.go`,
`relay/cmd/relay/{main,install}.go`, `relay/{state,coordclient,engine}/*.go`, `docs/relay.md`.
Tests: `server/coord/relay_test.go`, `server/hostctl/relay_test.go`, `relay/coordclient/
coordclient_test.go`, `relay/engine/{sync,revoke}_test.go`.

Changes since v0.2.1 in this chapter: relays authenticate the coordinator by the **pinned mesh
root** only (§4.6); relay sync carries **`revoked_serials`** (§4.3, §7); enrollment shows and
checks a **coordinator fingerprint** (§2.1); new relay setting `RELAY_NODE_SHARE` (§9).

**Changed in v0.5.7** (upstream commit cba7954; all of it in the relay binary):

- **The relay reconnects to the coordinator after renewing its certificate** (§4.6). The
  "relays lose the coordinator after their first renewal" hazard, present in every relay from
  v0.2.0 to v0.5.6, is fixed: after a renewal the relay's next request opens a new connection
  with the new certificate, and a relay sync answered 401 is repeated once on a new
  connection. Relays up to v0.5.6 still behave as before toward any coordinator (interop note
  in §4.6).
- **`relay enroll` refuses a coordinator that sends no fingerprint**, and takes
  `--fingerprint` to enroll only with the coordinator that has the given one (§2.1; the check
  itself is in `02-enrollment-and-web.md` §3.7).

The coordinator's side of this chapter is unchanged in v0.5.7: the relay tranche, relay
records and host commands, `POST /api/v1/relay/sync` with its rate limit, the ticket key, the
denylist and what goes into node maps (`server/coord/relay.go`, `server/coord/enroll.go`,
`server/hostctl/relay.go` and `relay/engine` did not change between `8f16cec` and `a622154`).
Two changes made elsewhere touch what is described here: a version that changes nothing in a
node's map is no longer sent to it, so a relay's usage report no longer costs every node a map
(§4.5), and a node's tickets are renewed with its lease (§6.2).

---

## 1. The relay tranche

### 1.1 Definition (coordinator)

There is exactly one built-in relay tranche per deployment (`server/coord/relay.go:48-96`,
`core/model/model.go:286-297,621-623`):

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
`hyperspace init` (`server/cmd/hyperspace/main.go:167-174`) and, as an **idempotent migration**,
at every coordinator start for stores that predate relays (`server/cmd/hyperspace/main.go:284-288`). Once the tranche
exists, a missing or expiring intermediate is rotated like any other tranche's (`relay.go:71-73`;
see `01-pki.md`).

### 1.2 Consequences (coordinator MUST)

- Relay-tranche nodes are **not mesh peers**: they never appear in any node's `peers`, `inbound`,
  `dns`, `search_domains`; no flow, pinhole or route involves them (`core/policy/policy.go:176-181,288`;
  `server/coord/netmap.go:85-86`).
- A relay-tranche node calling `POST /api/v1/node/sync` gets **403** `{"error":"relays are not
  mesh peers; use /api/v1/relay/sync"}` (`nodeapi.go:184-194`); `BuildNetMap` refuses relays
  (`netmap.go:47-50`). The 403 comes after the checks that precede it for any caller: since
  v0.5.7 the per-node rate limit on sync requests (429, `03-node-api.md` §3.1), then 409 for a
  changed identity and 400 for a body that does not parse (`nodeapi.go:40,171-183`).
- Relays get no service certificates (`nodeapi.go:445-447`, "relays get no service
  certificates").
- Observations reported by relays are not used as peer candidates (`netmap.go:195-197`).
- A relay's FQDN (its identity) is `<name>.relay.<mesh_domain>` (`netmap.go:31-35`).

### 1.3 The service user `svc-relay`

Every relay node is owned by the user `svc-relay` (`server/db/db.go:128-130`), created on demand
when the first relay enrollment is approved (`relay.go:98-116`):

| Field | Value |
|---|---|
| `username` | `svc-relay` |
| `display_name` | `relay service user (no sign-in)` |
| `status` | `active` |
| `roles` | exactly `["member"]` (never admin; store-enforced, `db.go:592-595`) |
| `enroll_tranches` | contains the relay tranche id (added if missing) |

Store invariants (`db.go:283-285,375-377,596-607,724-726`): `svc-relay` can't have credentials
or register keys (so it can never sign in); it may only have the relay tranche in
`enroll_tranches`, and no other user may; nodes in the relay tranche are owned by `svc-relay` and
`svc-relay` owns nothing else. Suspending `svc-relay` would make every relay inactive (§6).

---

## 2. Relay enrollment

Relays use the ordinary device-code enrollment (`02-enrollment-and-web.md`,
`POST /api/v1/enroll/start` and `/poll`) with these specifics.

### 2.1 Relay side (`relay enroll`, `relay/cmd/relay/main.go:94-184`)

1. `--server` and `--name` are required; `--name` MUST be a valid DNS label (`validate.Label`).
   **New in v0.5.7:** the optional `--fingerprint F`, "enroll only with the coordinator that
   has this fingerprint" (step 5).
2. Refuses if `<state>/identity.json` already exists ("already enrolled as …").
3. Generates an ECDSA P-256 identity key, plus a **throwaway** X25519 WireGuard key and ML-KEM-768
   key (public halves only are sent; private halves are discarded, since a relay is never a mesh
   peer, but `EnrollStart` requires valid keys).
4. Sends `api.EnrollStart` with: `name`, `tranche: "relay"`, `os` = GOOS, `arch` = GOARCH,
   `client_version` = relay version, `datapath: "relay"`, `wg_public_key` (32 B),
   `mlkem_static` (1184 B), `identity_key` (PKIX DER), `sig` (ASN.1 ECDSA over SHA-256 of
   `SigningBytes()`), with a 20 s timeout.
   This first contact uses the **public web PKI** for `control_host` (system roots plus the
   optional `--ca` file, TLS ≥ 1.2; `coordclient.New`, `relay/coordclient/coordclient.go:57-80`).
5. **Changed in v0.5.7:** checks the `fingerprint` of the start response before it prints
   anything (`api.CheckShownFingerprint`, `core/api/coordtls.go:66-85,100-110`;
   `relay/cmd/relay/main.go:150-152`; the rule and its vectors are in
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
   (`relay/coordclient/coordclient.go:176-196`). Up to v0.5.6 (new in v0.3.x) the line was
   printed only when the response had a fingerprint, and a response without one was accepted.
6. On success, **new in v0.3.x**, checks the result against the fingerprint it printed
   (`api.CheckEnrollFingerprint`, `core/api/coordtls.go:87-98,112-136`: SHA-256 over
   `"subspace coordinator fingerprint v1\x00" ‖ u32be(len root) ‖ root DER ‖ u32be(len key) ‖
   coordinator key`, first 16 bytes as eight dash-separated groups of four upper-case hex digits)
   and refuses to pin a different root/key (`relay: enrollment: coordinator fingerprint changed
   during enrollment (shown <a>, got <b>): not pinning`); then stores
   `identity.json` (§8) and prints the next step (`hyperspace relay set`). Up to v0.5.6 an
   empty printed fingerprint passed this check; since v0.5.7 there is always one (step 5). The
   approver must type the user code on the device page (`02-enrollment-and-web.md`).

### 2.2 Coordinator side (`server/coord/enroll.go:142-224,258-351`)

- `StartEnrollment` validates as for any node (label name, `os`/`arch`/`datapath`/
  `client_version` tokens with `datapath: "relay"` allowed (`enroll.go:117-131`), 32-byte WG key,
  ML-KEM-768 key size, P-256 identity key, proof of possession, tranche named `relay` exists) and
  answers with the coordinator `fingerprint` (unchanged in v0.5.7; a v0.5.7 relay now depends
  on it, §2.1).
- `ApproveEnrollment` for the relay tranche (fresh WebAuthn session required, as for all
  approvals):
  - the approving user MUST be an **admin**, else `only admins may approve relay enrollments`;
  - owner = `svc-relay` (ensured);
  - the node name MUST be unique among **all** nodes;
  - no mesh IP is allocated (`mesh_ip4` zero);
  - `key_expires_at = now + 90 days` (exposed-tranche key lifetime, `netmap.go:292-299`);
  - `datapath` is stored as `""` (not `relay`);
  - the node certificate is issued by the relay intermediate for `<name>.relay.<mesh_domain>`;
  - a relay record `{node_id, status: "disabled", created_at}` with no endpoints, priority 0 and
    empty serves is inserted in the same transaction.
- The `EnrollResult` is the same as for any node (`node_id`, `fqdn`, `cert_chain`, `root_ca`,
  `coordinator_key`, `key_expires_at`).

**Interop note:** in v0.5.7 (as in v0.2.1) nothing extends `key_expires_at` after enrollment
(only enrollment sets it; `grep KeyExpiresAt server/`). A relay node therefore becomes inactive 90 days after
enrollment: its sync gets 403, certificate renewal fails, and it disappears from maps. Recovery is
`hyperspace node delete <name>` plus a fresh `relay enroll` (after removing `identity.json`).

---

## 3. Relay records and admin commands

### 3.1 Model (`core/model/model.go:625-675`, table `relay`, keyed by `node_id`)

| JSON name | Type | Meaning |
|---|---|---|
| `node_id` | string | the relay's node (MUST be in the relay tranche; FK to `node`) |
| `priority` | uint32 | lower is tried first by nodes |
| `endpoints` | array of `RelayEndpoint` | where it listens (`null` when none) |
| `serves` | array of tranche ids, omitempty | tranches whose nodes may use it; empty = all (FK to `tranche`) |
| `status` | `"active"` \| `"disabled"` | |
| `created_at` | RFC 3339 | |

`RelayEndpoint`: `{"transport":"udp"|"tls","host":string,"port":uint16}`.

Validation (store-enforced, `model.go:655-675`, `db.go:467-476,611-634`):
- status ∈ {active, disabled}; an **active** relay needs ≥ 1 endpoint;
- every endpoint: transport `udp` or `tls`, non-empty host, port ≠ 0;
- every host passes `validate.RelayHost(host, relay_domain)` (`core/validate/validate.go:139-156`):
  an IP literal (any form `netip.ParseAddr` accepts), **or** a valid domain name strictly below
  `relay_domain` (equal to `relay_domain` is refused; names are refused entirely while
  `relay_domain` is unset). No override exists;
- `serves` has no duplicates and never contains the relay tranche;
- the node must be in the relay tranche.

Deleting a node (`hyperspace node delete`) also deletes its relay record and relay usage row,
and keeps its unexpired certificates revoked through the `retiredcerts` table (01 §7)
(`server/hostctl/commands.go:247-272`).

### 3.2 `relay_domain`

Deployment variable `relay_domain` (`validate.go:79-83,123-135`): optional; if set it MUST be a
valid domain, MUST NOT overlap (`Within` either way) `mesh_domain` or `gate_domain`, and MUST NOT
contain `control_host`. It is the **only** deployment variable that can change after init
(`db.go:226-238`).

### 3.3 Host commands (`hyperspace <cmd>`; `server/hostctl/relay.go`)

Positional arguments may precede or follow flags (`hostctl.go:89`). All writes are audited store
commits; every commit wakes node and relay long-polls.

| Command | Behaviour |
|---|---|
| `relay list` | table `RELAY PRIORITY STATUS SERVES ENDPOINTS DAY EGRESS/CAP USED REGISTRATIONS LAST SEEN`, sorted by priority then name; usage columns from the last report (live if synced since process start, else persisted); `-` / `never` without a report |
| `relay show <name>` | identity, node id, node status, key expiry, status, priority, serves, one `endpoint:` line each, and the last usage report (incl. `cap reached N times`, relay `version`) |
| `relay set <name> [--priority N] [--serves t1,t2\|all] [--endpoint udp:HOST:PORT]... [--endpoint tls:HOST:PORT]...` | at least one flag required. `--priority` 0..4294967295. `--endpoint` (repeatable) **replaces** the whole endpoint list (duplicates removed); `HOST` lower-cased, trailing dot removed, IPv6 in brackets; port 1..65535; each host checked with `RelayHost`. `--serves` takes tranche **names** (`all` or empty = all; stored as ids). A relay that is **fresh** (disabled with no endpoints, i.e. never configured) becomes **active** when this command sets `--priority` and it ends up with endpoints; a relay an admin disabled stays disabled. Prints `relay <name>: <status>, priority N, serves X, endpoints Y` |
| `relay disable <name>` | status → disabled |
| `relay enable <name>` | status → active; refused if the relay has no endpoints |
| `config show` | deployment variables; `relay_domain (not set)` if empty |
| `config set relay_domain <domain>` | lower-cased, trailing dot removed, `Deployment.Check()` applied; refused if any configured relay endpoint name would fall outside the new domain |

Endpoint text form in output: `udp:host:port` / `tls:[v6]:port`, space separated, `-` when none.
Byte units in `relay list` are decimal (`GB` = 10⁹).

**Interop note:** `relay list` shows `cap_bytes = 0` as `unlimited`, but a relay with cap 0
refuses **all** relaying (`07` §9) (`hostctl/relay.go:125-128`).

---

## 4. `POST /api/v1/relay/sync`

Source: `server/coord/relay.go:118-279`, `server/coord/nodeapi.go:47,61-67,128-168`,
`server/coord/limits.go:32,56,161-171`,
`server/coord/meshtls.go`, `relay/coordclient/coordclient.go`, `relay/engine/sync.go`,
`relay/cmd/relay/main.go:319-368`.

### 4.1 Request

- Method/path: `POST /api/v1/relay/sync` on `https://<control_host>`.
- Server authentication (**new in v0.3.x**, upstream finding #11): an enrolled v0.5.7 relay
  connects to `control_host` but sends the TLS SNI `hyperspace.<mesh_domain>` and accepts only a
  server certificate chaining to the mesh root it pinned at enrollment, for that name (§4.6). The
  coordinator serves that name with a mesh-root certificate on the same listener
  (`server/coord/meshtls.go`, `core/api/coordtls.go:16-64`; `01-pki.md`, `03-node-api.md`).
  A coordinator started with `-node-api-mesh-only` answers relay sync (and every enrolled-node
  API call) that did not arrive under that SNI with **421** `{"error":"the node API is served only
  under the mesh certificate (hyperspace.<mesh_domain>); update this client"}`
  (`meshtls.go:86-109`); by default it serves both.
- Auth: **node mTLS** with the relay's node certificate chain, exactly like node endpoints
  (`nodeAuth`, `03-node-api.md`): the chain must verify to the root; the node must exist and the
  leaf serial must be the one issued last; otherwise **401** with `node certificate required` /
  `node certificate not valid` / `node certificate revoked or node deleted`
  (`nodeapi.go:128-154`). The serial rule is why a relay has to leave the connection it
  opened with an older certificate once it has renewed (§4.6). **Since v0.5.6** relay sync is
  rate limited per calling node (§4.2 step 1); up to v0.5.5 it was not.
- Body: JSON `api.RelaySyncRequest`, at most `MaxRequestBody` = 1 MiB read; parsed with plain
  `json.Unmarshal` (unknown fields ignored). `Content-Type: application/json` is sent but not
  checked.

| JSON name | Type | Required | Meaning |
|---|---|---|---|
| `day` | string | yes | current cap day `YYYY-MM-DD` in the relay's fixed offset. **Since v0.5.6** the coordinator refuses any other non-empty value (§4.2 step 6); an empty or absent `day` is accepted |
| `egress_bytes` | uint64 | yes | bytes counted today (`07` §9) |
| `cap_bytes` | uint64 | yes | configured daily cap (0 = relaying refused) |
| `cap_reached_total` | uint64 | yes | cumulative refused-at-cap frames (never resets) |
| `registrations` | int | yes | live registrations now |
| `version` | string | yes | relay software version (e.g. `v0.5.7`); the coordinator keeps it only if, lower-cased, it is 1–64 characters of `a-z 0-9 . - + _`, else records `""` (`relay.go:243`, `enroll.go:96-115`) |
| `known_version` | uint64 | yes | `version` of the last `RelaySyncResponse` the relay applied; 0 = none since process start |

Example:

```json
{"day":"2026-11-21","egress_bytes":512340,"cap_bytes":1000000000,"cap_reached_total":0,"registrations":3,"version":"v0.5.7","known_version":0}
```

### 4.2 Processing order (coordinator MUST)

1. **Rate limit (since v0.5.6, unchanged in v0.5.7;** `nodeapi.go:47,161-168`,
   `limits.go:32,56,161-171`**).** Right
   after node authentication, before anything below, the call takes a token from the calling
   node's `relay sync` bucket: 30 at once, then one more every 2 s, per node id, in memory
   (`03-node-api.md` §3.1; v0.5.7 adds limits of the same kind to the other node calls, not to
   this one). A request refused with 401 by node authentication takes no token. With none
   left → **429**
   `{"error":"too many requests; try again in <n>s"}` and the header `Retry-After: <n>`,
   `<n>` = seconds until the next token, rounded up. The body is not read and nothing is
   recorded. The bucket is the caller's whatever its tranche, so a node that is not a relay
   gets this answer too once its tokens are used, instead of the 403 of step 5.
2. If the certificate identity's owner or tranche differs from the store (`strict` false) →
   **409** `{"error":"node identity changed; renew the node certificate"}`.
3. If the ticket key does not exist → **503** `{"error":"relay ticket key not ready"}`.
4. Malformed JSON → **400** `{"error":"malformed request"}`.
5. If the caller is not an **active relay-tranche node** (node exists, in the relay tranche, and
   `Active`: node status `active`, `key_expires_at` in the future, owner active) → **403**
   `{"error":"only active relays may sync as relays"}`. The relay **record** status does not
   matter here (a disabled relay record still syncs, with `enabled:false`).
6. **`day` (since v0.5.6;** `relay.go:244-248`**).** A `day` that is not empty and does not
   parse as a calendar date `YYYY-MM-DD` (Go `time.Parse` with layout `2006-01-02`: four-digit
   year, two-digit month and day, a date that exists) → **400**
   `{"error":"day must be YYYY-MM-DD"}`; nothing is recorded. An empty `day` passes. Up to
   v0.5.5 any string was stored, and audited, as sent.
7. Record the usage report (§4.5).
8. Long-poll loop (deadline `LongPoll`, default `api.DefaultLongPoll` = 55 s):
   - compute the relay's configuration (§4.4) from a consistent store view; if the caller is no
     longer an active relay → **403** `{"error":"relay is no longer active"}`;
   - compute its version (§4.4); if `version ≠ known_version` → **200** with the configuration;
   - else wait for any store commit (then recompute), the deadline (→ **204**, empty body), or the
     client going away (no response).

Error bodies are `{"error": "<text>"}` with `Content-Type: application/json` (`nodeapi.go:51-59`).

### 4.3 Response (200)

`api.RelaySyncResponse` (`core/api/api.go:293-304`):

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `ticket_key` | string | std base64 of the 32-byte Ed25519 public key | key tickets are signed with |
| `denylist` | array of string | std base64 of 32-byte WireGuard keys, sorted bytewise ascending; `[]` (never `null`) when empty | keys to refuse (§6) |
| `revoked_serials` | array of string, **omitted when empty** (**new in v0.3.x**) | lower-case hex certificate serials (Go `SerialNumber.Text(16)`, no leading zeros), sorted ascending, no duplicates | node certificates to refuse at registration and drop (§6.1, `07` §5.3) |
| `enabled` | bool | | relay record exists and `status == "active"` |
| `version` | uint64 | never 0 | version of this configuration |

Example:

```json
{"ticket_key":"Hk3m3l0v2u8Yc3Wq7j1oWvJ0yq0aF8Xk2f0bM9Q4c1E=","denylist":["kq7Cw0n2s6m1xY8b3V9z0aQ4r5t6u7w8y9A0B1C2D3E="],"revoked_serials":["5d1f3a9c0e5d7b2a4c8e6f10b3a7c921"],"enabled":true,"version":48213}
```

A v0.2.x relay ignores `revoked_serials` (unknown JSON field).

### 4.4 Configuration and versions (coordinator)

- Configuration = (ticket public key, sorted denylist, revoked serials, enabled). Its digest is
  FNV-1a 64 over `ticket_key || enabled byte (0/1) || for each denylist key: uint32 BE length ||
  key || for each revoked serial: serial ASCII || 0x00` (`relay.go:161-190`). The digest is
  internal; only the resulting `version` is on the wire.
- Version rule (`relay.go:196-209`), per relay, in coordinator memory: if the digest equals the
  digest last versioned for this relay, reuse that version; otherwise the new version is
  `max(store sequence, 1)`, or `previous version + 1` if that would not be larger. Versions
  therefore **grow whenever the configuration changes** and, because they start from the store
  sequence (which only grows and survives restarts), a restarted coordinator never reuses a
  version the relay holds for a different configuration.
- `known_version = 0` never equals a current version, so a relay's first sync after starting is
  always answered at once.
- After a coordinator restart the in-memory table is empty, so the first sync of each relay gets a
  new version (usually ≠ the relay's `known_version`) and an immediate 200 even if nothing
  changed. Implementations MAY do this; relays MUST tolerate it.

A from-scratch coordinator need not reproduce the digest or the exact numbers; it MUST ensure:
`version ≠ 0`; a changed configuration gets a version different from (v0.5.7: greater than) any
the relay may hold; an unchanged configuration within one process keeps its version.

Note: revoked serials leave the list when the certificate's `not_after` passes (§6.1), which
changes the configuration without a store commit; a waiting relay sees it at the next answer
(long-poll deadline or any commit). The same holds for a node whose `key_expires_at` passes
and so joins the denylist: the version bump the coordinator makes for node maps at that
instant (since v0.5.6, `03-node-api.md` §5.5) is not a store commit, and relay sync waits on
store commits only
(`relay.go:254,270-271`).

### 4.5 Usage persistence (coordinator)

`recordRelayUsage` (`relay.go:25-33,133-157`) keeps the latest report per relay in memory with
`last_seen = now`, and writes it to the store table `relayusage` (`db.RelayUsageRow`:
`{"node_id","report":<RelaySyncRequest>,"at"}`, `db.go:132-138,478-483`, actor = the node,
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

**Interop note:** each persist is a store commit, which bumps the global map version. **Up to
v0.5.6** every node then received a new network map (with new tickets, causing all clients to
re-register with all relays, `07` §11.2; since v0.3.x over a second connection, without a
gap). **Since v0.5.7** the coordinator builds each waiting node's map for the new version,
finds it equal to the one the node holds (a usage row is in no map) and sends nothing
(`03-node-api.md` §5.9; `server/coord/nodeapi.go:245-308`): a relay's usage reports no longer
reach the nodes, except through a map that is due anyway (a lease half over, a coordinator
that restarted). A relay refusing
frames at its cap, or at any node's daily share (`07` §8.4), changes `cap_reached_total` between
syncs and triggers a persist on its syncs: since v0.5.6 at most one a minute per relay (up to
v0.5.5 on every sync, and with no bound on how often a relay could sync).

### 4.6 Relay client behaviour (`relay/engine/sync.go`, `relay/cmd/relay/main.go:243-368`)

- HTTP client (**changed in v0.3.x**, `coordclient.NewPinned`,
  `relay/coordclient/coordclient.go:82-110`; `core/api/coordtls.go:46-64`): dials `identity.json`'s `server` URL (`https://
  <control_host>`) with TLS ≥ 1.2, **SNI and verified name `hyperspace.<mesh_domain>`**, and the
  pinned `root_ca` as the **only** trusted root (system roots and the `--ca` file are not used
  after enrollment). `<mesh_domain>` is the single permitted DNS domain of the pinned root's name
  constraints; a root without exactly one is refused and the relay does not start. Client
  certificate = current relay identity, read at each **new** handshake; a connection keeps the
  certificate it was opened with, which is why the relay reconnects after a renewal (below).
  HTTP/2 attempted; idle pooled connections kept 90 s; response-header timeout
  `DefaultLongPoll + 15 s` = 70 s; overall timeout `+20 s` = 75 s; responses read up to 4 MiB
  (`coordclient.go:95-110,135`).
- A relay MUST NOT authenticate the coordinator by the public web PKI after enrollment: the ticket
  key, denylist, revoked serials and renewed certificates all arrive over this channel.
- Loop:
  - **204** → poll again immediately (backoff reset to 5 s);
  - **200** → apply (§7); wait `30 s − elapsed` (`SyncInterval`) if nothing changed, **1 s** if
    the configuration changed; cache the configuration to `config.json`;
  - **409** → renew the certificate (`POST /api/v1/node/renew`) and retry once in the same attempt;
  - **401** (**new in v0.5.7**, `relay/cmd/relay/main.go:331-337`), from the first request or
    from the retry after a 409 → open new connections (`Reconnect`, below) and repeat the sync
    **once** in the same attempt; a second 401 is an error like any other;
  - any other error (403, 400, 429, 503, transport, and up to v0.5.6 also 401) → keep serving on the cached
    configuration, back off 5 s, doubling to 60 s. A **429** from the rate limit of §4.2
    (since v0.5.6) is such an error: the relay does not read `Retry-After`, logs
    `coordinator sync failed; serving on cached configuration` once, and its first retry,
    5 s later, finds a token (one is due every 2 s). Older relays treat it the same way: this
    loop (`relay/engine/sync.go`) has not changed since v0.2.0. A relay that syncs as the loop
    does stays far below the limit: one request per long-poll, or 1 s after a changed
    configuration.
- The relay MUST keep forwarding on its cached configuration while the coordinator is unreachable
  or refusing (tickets still expire, bounding the damage).
- After a successful renewal a relay MUST make its next coordinator request on a **new** TLS
  connection presenting the new chain, because the
  coordinator retires the old serial at once (`03` §7 step 5) and answers 401 on any connection
  still authenticated with it. It MUST NOT count on the old connection going idle: a relay
  that long-polls back to back keeps its HTTP/2 connection busy for good.
- **v0.5.7 does this** (`Client.Reconnect`, `relay/coordclient/coordclient.go:28-55,104-109`;
  `relay/cmd/relay/main.go:287-312`; test `TestReconnectPresentsTheNewCertificate`,
  `relay/coordclient/coordclient_test.go:165-217`). Once a renewal has succeeded, the new chain
  has been saved to `identity.json` and installed for the relay's own listener, the relay
  replaces its HTTP client by one with no connections and closes the idle connections of the
  old one. Every later request, sync or renewal, opens a new connection, whose handshake
  presents the certificate current at that moment. A request in flight when the renewal
  happens (normally the sync long-poll, when the renewal comes from the hourly check) ends on
  the old connection: the coordinator authenticated it when it arrived and answers it as
  usual. The same `Reconnect` runs when a relay sync is answered 401 (the Loop above), which
  covers a connection that outlived its certificate for another reason.

**Interop note (relays up to v0.5.6: 401 from the first renewal on).** Every relay from
v0.2.0 to v0.5.6 lacks the reconnect. Its HTTP client keeps the HTTP/2 connection the renewal
itself was made on, and the client certificate is chosen only at handshake time, so every
later sync and renewal on that connection presents the retired certificate and gets **401**
`node certificate revoked or node deleted` (`server/coord/nodeapi.go:143-152`; in those
versions nothing closes idle connections or sends `Connection: close`, and the 409 path's
immediate retry fails the same way). Because such a relay long-polls back to back, its sync
back-off never exceeds 60 s and idle connections are kept 90 s (coordinator `IdleTimeout`
2 min), the connection is never retired, so the relay loses coordinator contact at its
first renewal (about 4 days after its certificate was issued: certificates live 7 days and are
renewed with fewer than 3 left) until the process restarts or the
connection breaks for another reason (coordinator restart, network error). Meanwhile it keeps
forwarding on the cached configuration (including the cached revoked serials): the denylist,
revoked serials and `enabled` no longer reach it, its usage is no longer reported, and its
next renewal fails too, so nodes accept its listener certificate (the renewed one) only until
that expires 7 days later. Upstream found this on a relay in service (commit cba7954). It is
the relay's fault, not the coordinator's, and it is the same against a coordinator of any
version, v0.5.7 included: **a relay up to v0.5.6 has to be restarted after each renewal, or
replaced by v0.5.7.** A v0.5.7 coordinator
answers a renewal that is not due (more than half the 7-day lifetime left, same identity and name)
with **429** and `Retry-After` (`nodeapi.go:352-372`), which does not affect relays (they renew
with fewer than 3 days left), and rate limits renewals to 3 per hour per node. A replacement
coordinator MAY close the connection after answering a successful renewal (HTTP/2 GOAWAY or
`Connection: close`) so relays up to v0.5.6 recover; it MUST NOT relax the serial check.

**Interop note:** a relay whose **node** was disabled or quarantined gets 403 and keeps forwarding
on its cached configuration (until registrations' tickets expire), but nodes stop receiving it in
their maps. To stop a relay from forwarding at once, use `hyperspace relay disable` (sent as
`enabled:false`).

**Interop note (mixed versions):**
- A **v0.5.7 relay with a v0.2.x coordinator** cannot sync or renew at all: the v0.2.x
  coordinator has no mesh-root certificate for `hyperspace.<mesh_domain>`, so every TLS handshake
  fails. The relay keeps forwarding on its cached configuration until its certificate expires
  (≤ 7 days), after which nodes refuse it. Upgrade the coordinator before the relays. A v0.5.7
  relay cannot enroll with such a coordinator either: it sends no fingerprint (§2.1).
- A **v0.2.x relay with a v0.5.7 coordinator** syncs as before (SNI `control_host`, public
  certificate) unless the coordinator runs with `-node-api-mesh-only`, in which case every sync and
  renewal gets 421 and the relay serves on its cache until its certificate expires. It ignores
  `revoked_serials`. Its relayproto (version 1) does not interoperate with v0.3.x clients anyway
  (`07` §13).

Note: docs/relay.md says "relay/sync every 30 s (long-poll)"; v0.5.7 long-polls back to back and
uses the 30 s pacing only when the coordinator answers 200 without a change.

---

## 5. Relay ticket key lifecycle

- **Creation:** an Ed25519 key with purpose `relay-ticket`, no tranche, stored in the `key`
  table, its 32-byte seed sealed with the KEK (like the route-assertion key), created by
  `EnsureRelay` at init or at the first start of a coordinator that has none (`relay.go:52-65`,
  `server/ca/ca.go:56-58,99-109,299-304,558-576`).
- **Use:** the coordinator signs each node's ticket bundle in `BuildNetMap` (§6.2) and sends the
  public key in every relay sync response. If the key is missing, maps carry no `tickets` and relay
  sync returns 503.
- **Signature:** `sig = Ed25519(ticket_key, payload)` over the raw JSON bytes of `api.Tickets`
  (Go `json.Marshal` field order `src_node, src_key, dsts, issued, expires`), no context string.
- **Rotation:** v0.5.7 has **no rotation command or schedule**; the key lives forever. Relays pin
  whatever 32-byte key the latest sync returns and record when it first appeared
  (`ticket_key_since`). If the key ever changed, registrations made with the old key stay until
  expiry, new registrations need maps signed with the new key, and relays refuse old-key tickets
  (`bad ticket signature`). There is no overlap window.

---

## 6. Denylist, relays and tickets in node maps

### 6.1 Denylist and revoked serials (`relay.go:159-190`)

The denylist sent to every relay = WireGuard public keys of all nodes that are **not Active and
not in the relay tranche**, sorted bytewise. Not Active = node status ≠ `active` (disabled,
quarantined, …), or `key_expires_at ≤ now`, or owner not `active` (e.g. suspended)
(`core/policy/policy.go:137-146`). Relay nodes are never denylisted (their WireGuard keys are
throwaway). Changes reach waiting relays within moments (the long-poll wakes on the commit; test
`TestRelaySync`). Note the long-poll wakes only on store commits, so a key expiring by time alone
is reflected at the next sync answer (≤ 55 s plus pacing).

`revoked_serials` (**new in v0.3.x**) is the same list the network map carries
(`revokedSerials`, `server/coord/netmap.go:312-345`; `04-netmap-and-policy.md`): for every node
that is not Active (relays included), its current node certificate serial and the serials of its
unexpired service certificates; plus, for every node, the serials of certificates retired before
expiry (issued for an owner or tranche the node no longer has) that have not yet expired; plus
(new in v0.4.0) the unexpired certificates of deleted nodes (`retiredcerts`); sorted, duplicates
removed. Serials are `SerialNumber.Text(16)` (lower-case hex). A relay matches them
against the serial of the client certificate a registration was made with (`07` §5.3, §5.5).
Certificates superseded by an ordinary renewal are **not** listed (the coordinator retires them
only for its own API, by checking the last-issued serial); a renewal after a rename does list
them (new in v0.4.1, 03 §7).

### 6.2 Relays and tickets in `NetMap` (`netmap.go:69-75,135-176`)

For a node that is **Active** (otherwise the map is quarantined: no peers, **no relays, no
tickets**):

- `relays` = relay records with `status == "active"` whose node is Active, and whose `serves` is
  empty or contains the receiving node's tranche id; sorted by `priority` ascending, then `name`
  ascending. Each entry: `{"name": node name, "node_id", "identity": "<name>.relay.<mesh_domain>",
  "priority", "endpoints": [{"transport","host","port"}...]}` (`api.Relay`, `api.go:208-223`).
  Omitted (`omitempty`) when empty.
- `tickets` = `SignedTickets` over `Tickets{src_node: self id, src_key: self WG key, dsts: the
  WG keys of exactly the peers in this map (in peer order; includes reply-only peers), issued:
  now, expires: the map's lease_expires (= issued + 24 h, `NetMapLeaseValid`)}`. `dsts` is `[]`
  when there are no peers; the bundle is present whenever the ticket key exists (even with no
  relays). A bundle is made for every map that is built, and reaches the node only with a map
  that is sent. **Since v0.5.7** a map that changes nothing for a node is not sent
  (`03-node-api.md` §5.9), so a node no longer gets new tickets with every version of the
  mesh; it gets them with every change to its own map and, because the coordinator sends the
  map again when the lease the node holds is half over, at least every 12 hours while it
  syncs. The tickets are left out of the comparison that decides whether a map changed.
- Clients MUST hand these to the relay protocol unchanged (`07` §5.2) and MUST NOT use relays or
  tickets from a quarantined or lease-expired map (`client/daemon/daemon.go:617-621`).
- The map's `revoked_serials` also lists revoked **relay** certificates; v0.5.7 clients refuse a
  relay whose certificate serial is listed (`07` §5.1).

The coordinator does not know or filter by relay software version: a v0.2.x relay and a v0.3.x
relay are listed alike, although each can serve only clients of its own relayproto version
(`07` §13).

`serves` is enforced only here (coordinator side); relays do not know tranches.

Example `relays` entry:

```json
{"name":"aws","node_id":"q3v7x2k6m4n5p6r7s2t3u2w3xy","identity":"aws.relay.mesh.example.net","priority":10,
 "endpoints":[{"transport":"udp","host":"aws.relay.example.net","port":41900},
              {"transport":"tls","host":"aws.relay.example.net","port":443}]}
```

---

## 7. Applying a sync response (relay MUST)

`engine.Apply` (`relay/engine/engine.go:219-281`):

1. If `ticket_key` is exactly 32 bytes and differs from the current key, install it and set
   `ticket_key_since = now`; a key of any other length is ignored (the old one is kept).
2. Set `enabled`.
3. Replace the denylist with the 32-byte entries (others ignored).
4. Replace the revoked-serial set with `revoked_serials` (lower-cased; an absent field means
   none) (**new in v0.3.x**).
5. **Immediately drop** every registration whose key is now denylisted or whose client
   certificate serial is now revoked (closing its TLS connection) (test `TestRevokedCertificates`).
6. Remember `version` as `known_version` for the next request.
7. Report "changed" iff the cached form (`config.json` content without `synced_at`, now including
   `revoked_serials`) changed.

The cached configuration (`config.json`, §8) is loaded at start, so revocations survive a relay
restart while the coordinator is unreachable (`engine.go:190`).

Effects of the configuration: `enabled:false` → Data refused with `Denied` (registrations and Echo
still work); no ticket key → registrations refused (`07` §5.3).

---

## 8. Relay state directory

Default `/var/lib/relay` (`relay/state/state.go:29-30`), overridable by `--state` or
`RELAY_STATE`. Directory mode 0700, files 0600, every write atomic: temp file `.<name>.*` in the
directory, fsync, rename, directory fsync (`state.go:139-198`). JSON, two-space indented, trailing
newline.

| File | Written by | Content |
|---|---|---|
| `identity.json` | `relay enroll`, certificate renewal | `server` (coordinator URL), `ca_file` (omitempty; used only by `relay enroll` since v0.3.x), `name`, `node_id`, `fqdn`, `identity_key` (base64 PKCS#8 ECDSA P-256), `cert_chain` (array of base64 DER: leaf, intermediate), `root_ca` (base64 DER, pinned at enrollment; since v0.3.x also the only root trusted for the coordinator), `coordinator_key` (base64), `enrolled_at` |
| `usage.json` | `relay serve` (every 5 s if changed, at exit) | `day`, `bytes`, `cap_reached_total` (`07` §9) |
| `config.json` | `relay serve`, after each 200 sync | `ticket_key` (omitempty), `ticket_key_since` (omitzero), `denylist` (omitempty), `revoked_serials` (omitempty, **new**), `enabled`, `synced_at` (omitzero) |
| `status.json` | `relay serve`, every 5 s and at exit | informative, for `relay status` (below) |

On start, `relay serve` loads `identity.json` (required: "not enrolled: run relay enroll …"),
`usage.json` and `config.json` (both optional) and serves at once on the cached configuration.

`status.json` (informative; `state.go:107-137`): `written`, `version`, `name`, `fqdn`, `udp`,
`tls`, `day`, `relay_egress_bytes_today`, `relay_egress_cap_bytes`, `relay_cap_reached_total`,
`enabled`, `ticket_key_known`, `ticket_key_since`, `denylisted` (count), `last_sync_attempt`,
`last_sync_ok`, `last_sync_error`, `cert_not_after`, `registrations` (array of `{node_id, key
(base64 WG key), udp, last_seen, expires}`, sorted by node id).

---

## 9. Relay binary: commands, flags, environment, service

`relay <command>` (`relay/cmd/relay/main.go:43-83`); errors print `relay: <err>` and exit 1;
usage errors exit 2.

| Command | Flags (env default) | Notes |
|---|---|---|
| `enroll` | `--server URL` (required), `--name NAME` (required), `--state DIR` (`RELAY_STATE`, else `/var/lib/relay`), `--ca FILE` (extra PEM CA for the control host's TLS cert), `--fingerprint F` (**new in v0.5.7**: enroll only with the coordinator that has this fingerprint; any spelling with the same 32 hex digits) | §2.1. Since v0.5.7 it fails if the coordinator sends no fingerprint |
| `serve` | `--state DIR` (`RELAY_STATE`), `--udp ADDR` (`RELAY_UDP`, else `:41900`), `--tls ADDR` (`RELAY_TLS`, else `:443`) | env `RELAY_DAILY_CAP` (default `1GB`), `RELAY_NODE_SHARE` (**new**, default `25%`; `07` §9), `RELAY_DAY_UTC_OFFSET` (default `+09:00`); stops on SIGINT/SIGTERM; refuses to start on a bad value |
| `status` | `--state DIR`, `--json` | reads `status.json`; "status is stale" if older than 30 s; ends with Prometheus-style lines `relay_egress_bytes_today N`, `relay_egress_cap_bytes N`, `relay_cap_reached_total N`, `relay_registrations N` |
| `install` | `--bin PATH` (default `/usr/local/bin/relay`), `--state DIR` (default `/var/lib/relay`) | Linux + root only; needs an existing system user `relay`; copies itself to `--bin`, writes `/etc/relay/relay.env` (if absent) and `/etc/systemd/system/relay.service`, chowns the state dir to `relay`, `systemctl daemon-reload` + `enable`; restarts the service if already enrolled |
| `version` / `--version` | | prints `relay <version>` |

An environment variable set to the empty string counts as unset (`envOr`, `main.go:85-90`).

`serve` runtime duties (`relay/cmd/relay/main.go:195-422`):
- UDP and TCP listeners; a listener failure stops the process.
- Maintenance every 5 s (sweep expired registrations, flush usage), status file every 5 s.
- Coordinator sync loop (§4.6).
- **Certificate renewal:** checked at start and hourly; renews via `POST /api/v1/node/renew` with
  the same identity key when fewer than **3 days** remain (node certificates live 7 days), and on
  a 409 from relay sync. The new chain is saved to `identity.json` (FQDN updated from the leaf's
  first DNS SAN) and used for new TLS handshakes on both the relay listener and the coordinator
  client; **since v0.5.7** the coordinator client then drops its connections, so the next
  request makes such a handshake (§4.6). Up to v0.5.6 it kept the connection it had.

Systemd unit (informative; `install.go:21-80`): `User=relay`, `EnvironmentFile=-/etc/relay/relay.env`,
`Environment=RELAY_STATE=<dir>`, `ExecStart=<bin> serve`, `Restart=always`, `RestartSec=2`,
`AmbientCapabilities=CAP_NET_BIND_SERVICE` (TLS on 443), `ProtectSystem=strict`,
`ReadWritePaths=<dir>`, plus standard hardening. The env file written by `install` (unchanged; it
does not set `RELAY_NODE_SHARE`, so the 25 % default applies):

```
RELAY_DAILY_CAP=1GB
RELAY_DAY_UTC_OFFSET=+09:00
RELAY_UDP=:41900
RELAY_TLS=:443
```

Deployment (informative; `deploy/aws/relay.yaml`): the host firewall must admit UDP on the relay
UDP port (default 41900) and TCP on the TLS port (default 443) from anywhere.

---

## 10. Compatibility

- Coordinator migration: a v0.5.7 coordinator started on a store created by v0.1.x creates the
  relay tranche, its intermediate and the ticket key on start (idempotent, `server/cmd/hyperspace/main.go:284-288`;
  test `TestRelayMigration`). Tranche rows written before milestone 8 may carry an obsolete
  `may_relay_for` field; it is ignored on load and dropped on the next write
  (`model.go:281-283`).
- v0.1.x clients ignore `relays`/`tickets` in maps; relays never see them. A v0.1.x coordinator
  has no relay sync endpoint (a v0.5.7 relay pointed at it fails the pinned TLS handshake anyway,
  §4.6, and never learns a ticket key, so it refuses all registrations).
- v0.2.x coordinator ↔ v0.5.7 relay, v0.5.7 coordinator ↔ v0.2.x relay: §4.6 interop note. The
  relay sync request and response are otherwise unchanged except for the added
  `revoked_serials`.
- v0.2.x relays and v0.3.x relays can be listed in the same maps but each serves only clients of
  its own relayproto version (`07` §13); the coordinator cannot tell them apart.
- **Coordinator on v0.5.6 or later ↔ relays up to v0.5.5** (since v0.5.6): works unchanged. The request
  and response are the same; such a relay sends a `day` its own clock formatted as a date,
  syncs about once a minute, and treats a 429, should it get one, as any error (§4.6).
  **v0.5.6 relay ↔ coordinator up to v0.5.5:** works unchanged; the relay's side of the sync
  did not change in v0.5.6. Neither has to be upgraded first.
- **v0.5.7 relay ↔ coordinators from v0.3.3 to v0.5.6** (new in v0.5.7): works, and better
  than a v0.5.6 relay did: the request and response are the same, and the relay now survives
  its own renewals (§4.6), which needs nothing from the coordinator. Such coordinators send
  the fingerprint `relay enroll` now requires (the v0.3.3 snapshot already does; v0.2.x does
  not, and v0.3.0 – v0.3.2 were not examined).
  **v0.5.7 coordinator ↔ relays up to v0.5.6:** the coordinator's side of relay sync did not
  change, so they sync as with a v0.5.6 coordinator, and stop at their first renewal as with
  any coordinator (§4.6 interop note). A deployment gains nothing for its relays by upgrading
  the coordinator; it has to upgrade the relays. Neither has to be upgraded first.

---

## 11. Interop notes and docs/code differences (summary)

- **Interop note:** relay nodes' keys expire 90 days after enrollment with no extension path
  (§2.2).
- **Interop note:** up to v0.5.6 every relay usage persist sent every node a new map (§4.5),
  since v0.5.6 at most one a minute per relay; since v0.5.7 it sends none, because a map that
  changes nothing for a node is not sent.
- **Interop note:** since v0.5.6 relay sync answers 429 past 30 calls at once and one per 2 s,
  and 400 for a `day` that is not a date (§4.2).
- **Interop note:** disabling a relay's node (vs. its relay record) doesn't stop forwarding on the
  cached configuration (§4.6), although its certificate serial is then in every node's
  `revoked_serials`, so v0.5.7 clients stop connecting to it.
- **Interop note:** `relay list` shows cap 0 as `unlimited` (§3.3).
- **Interop note:** after a certificate renewal every relay up to v0.5.6 keeps using its
  pooled coordinator connection with the retired certificate and gets 401 on every sync and
  renewal until it is restarted (§4.6). **Fixed in v0.5.7**, in the relay: it reconnects after
  a renewal and once on any 401 from relay sync.
- **Interop note:** a v0.5.7 relay cannot reach a v0.2.x coordinator (pinned mesh TLS, §4.6),
  and since v0.5.7 cannot enroll with one either (no fingerprint, §2.1);
  upgrade the coordinator first.
- **Interop note:** since v0.5.7 `relay enroll` fails against a coordinator whose
  `enroll/start` answer has no `fingerprint`; a from-scratch coordinator MUST send it
  (`02-enrollment-and-web.md` §3.7).
- docs/relay.md vs v0.5.7: the doc says of relay sync "active relay-tranche node only; others
  get 403" and "persisted at most hourly, or at once on a new day / new cap hit"; since v0.5.6
  any caller can get 429 first, a `day` that is not a date gets 400, and "at once" is at most
  once a minute (§4.2, §4.5; the doc was changed neither in v0.5.6 nor in v0.5.7); sync pacing (§4.6); usage flush 5 s (doc: "at least every 10 s");
  `relay install` also accepts `--state` (not in usage text); the doc says the relay sync
  `Version` "grows whenever ticket key, denylist or enabled change", but the v0.5.7 digest also
  covers `revoked_serials` (§4.4). The doc does not mention the reconnect after a renewal or
  the retry on 401 (§4.6).
- `relay enroll --fingerprint` is in `docs/spec.md` (the "First contact" paragraph, updated in
  v0.5.7) but not in the relay's own usage text, which still lists `[--state DIR] [--ca FILE]`
  only (`relay/cmd/relay/main.go:46`).
- The comment on `ErrNoFingerprint` says "Every coordinator since v0.5.0 sends one"
  (`core/api/coordtls.go:66-67`). Coordinators have sent `fingerprint` for longer: the v0.3.3
  snapshot (`b5a5b7a`) already fills it in the `enroll/start` answer; v0.2.1 (`0193685`) does
  not. The refusal therefore shuts out coordinators before v0.3.x, not v0.3.3 – v0.4.x.

## 12. Open questions

- Ticket key rotation procedure is undefined in v0.5.7 (§5).
- The 401 retry of §4.6 exists for relay sync only. A renewal (`POST /api/v1/node/renew`)
  answered 401 is not repeated on a new connection (`relay/cmd/relay/main.go:287-291`); it is
  the next sync's 401 that makes the relay reconnect, and the hourly check then renews on the
  new connection. If the coordinator issued a certificate whose answer never reached the
  relay, reconnecting does not help: the relay holds only the retired certificate, every
  request gets 401, and it has to be enrolled again (derived from the code; not exercised by a
  test).
- `revoked_serials` drops a registration only if the relay's **current** registration for that
  WireGuard key was made with the revoked certificate; tickets (signed per map, 24 h) are not
  tied to a certificate serial, so a node can re-register with a new, valid certificate and the
  same tickets. This is consistent (the node is then active again), but it means the serial list
  is not a substitute for the denylist.
- The version number values after a coordinator restart are not reproducible across
  implementations (and need not be); only the inequality rules of §4.4 are normative.
