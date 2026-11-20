<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 08 — Relays and the coordinator (tranche, enrollment, records, sync, tickets, relay host)

Release: subspace **v0.2.1** (commit 0193685). Copyright (c) 2026, Mirae Research.

This document covers everything between a **relay** and the **coordinator**, how the coordinator
puts relays and tickets into node maps, the admin commands that configure relays, and the relay
binary's local state, flags and environment. The node ↔ relay wire protocol is in
`07-relay-protocol.md`.

Sources: `server/coord/{relay,netmap,enroll,nodeapi}.go`, `server/hostctl/relay.go`,
`server/hostctl/commands.go`, `server/db/db.go`, `server/ca/ca.go`, `core/model/model.go`,
`core/policy/policy.go`, `core/validate/validate.go`, `core/api/api.go`, `relay/cmd/relay/
{main,install}.go`, `relay/{state,coordclient,engine}/*.go`, `docs/relay.md`. Tests:
`server/coord/relay_test.go`, `server/hostctl/relay_test.go`, `relay/coordclient/
coordclient_test.go`, `relay/engine/sync_test.go`.

---

## 1. The relay tranche

### 1.1 Definition (coordinator)

There is exactly one built-in relay tranche per deployment (`server/coord/relay.go:43-91`,
`core/model/model.go:281-292,573-575`):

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
at every coordinator start for stores that predate relays (`main.go:283-287`). Once the tranche
exists, a missing or expiring intermediate is rotated like any other tranche's (`relay.go:66-68`;
see `01-pki.md`).

### 1.2 Consequences (coordinator MUST)

- Relay-tranche nodes are **not mesh peers**: they never appear in any node's `peers`, `inbound`,
  `dns`, `search_domains`; no flow, pinhole or route involves them (`core/policy/policy.go:133-138,
  245`; `server/coord/netmap.go:83-84`).
- A relay-tranche node calling `POST /api/v1/node/sync` gets **403** `{"error":"relays are not
  mesh peers; use /api/v1/relay/sync"}` (`nodeapi.go:156-165`); `BuildNetMap` refuses relays.
- Relays get no service certificates (`nodeapi.go:305-306`, "relays get no service
  certificates").
- Observations reported by relays are not used as peer candidates (`netmap.go:185`).
- A relay's FQDN (its identity) is `<name>.relay.<mesh_domain>` (`netmap.go:27-31`).

### 1.3 The service user `svc-relay`

Every relay node is owned by the user `svc-relay` (`server/db/db.go:48-50`), created on demand
when the first relay enrollment is approved (`relay.go:93-111`):

| Field | Value |
|---|---|
| `username` | `svc-relay` |
| `display_name` | `relay service user (no sign-in)` |
| `status` | `active` |
| `roles` | exactly `["member"]` (never admin; store-enforced, `db.go:414-417`) |
| `enroll_tranches` | contains the relay tranche id (added if missing) |

Store invariants (`db.go:193-194,285-286,418-428,539-540`): `svc-relay` can't have credentials
or register keys (so it can never sign in); it may only have the relay tranche in
`enroll_tranches`, and no other user may; nodes in the relay tranche are owned by `svc-relay` and
`svc-relay` owns nothing else. Suspending `svc-relay` would make every relay inactive (§6).

---

## 2. Relay enrollment

Relays use the ordinary device-code enrollment (`02-enrollment-and-web.md`,
`POST /api/v1/enroll/start` and `/poll`) with these specifics.

### 2.1 Relay side (`relay enroll`, `relay/cmd/relay/main.go:92-174`)

1. `--server` and `--name` are required; `--name` MUST be a valid DNS label (`validate.Label`).
2. Refuses if `<state>/identity.json` already exists ("already enrolled as …").
3. Generates an ECDSA P-256 identity key, plus a **throwaway** X25519 WireGuard key and ML-KEM-768
   key (public halves only are sent; private halves are discarded, since a relay is never a mesh
   peer, but `EnrollStart` requires valid keys).
4. Sends `api.EnrollStart` with: `name`, `tranche: "relay"`, `os` = GOOS, `arch` = GOARCH,
   `client_version` = relay version, `datapath: "relay"`, `wg_public_key` (32 B),
   `mlkem_static` (1184 B), `identity_key` (PKIX DER), `sig` (ASN.1 ECDSA over SHA-256 of
   `SigningBytes()`), with a 20 s timeout.
5. Prints the verification URL and user code; polls `/api/v1/enroll/poll` every
   `max(interval,1)` seconds until `expires_at`: `202` = pending, transport errors = keep polling,
   any other non-200 = fail (`relay/coordclient/coordclient.go:129-149`).
6. On success stores `identity.json` (§8) and prints the next step (`hyperspace relay set`).

### 2.2 Coordinator side (`server/coord/enroll.go:90-138,175-265`)

- `StartEnrollment` validates as for any node (label name, 32-byte WG key, ML-KEM-768 key size,
  P-256 identity key, proof of possession, tranche named `relay` exists).
- `ApproveEnrollment` for the relay tranche (fresh WebAuthn session required, as for all
  approvals):
  - the approving user MUST be an **admin**, else `only admins may approve relay enrollments`;
  - owner = `svc-relay` (ensured);
  - the node name MUST be unique among **all** nodes;
  - no mesh IP is allocated (`mesh_ip4` zero);
  - `key_expires_at = now + 90 days` (exposed-tranche key lifetime, `netmap.go:237-242`);
  - `datapath` is stored as `""` (not `relay`);
  - the node certificate is issued by the relay intermediate for `<name>.relay.<mesh_domain>`;
  - a relay record `{node_id, status: "disabled", created_at}` with no endpoints, priority 0 and
    empty serves is inserted in the same transaction.
- The `EnrollResult` is the same as for any node (`node_id`, `fqdn`, `cert_chain`, `root_ca`,
  `coordinator_key`, `key_expires_at`).

**Interop note:** in v0.2.1 nothing extends `key_expires_at` after enrollment (only enrollment
sets it; `grep KeyExpiresAt server/`). A relay node therefore becomes inactive 90 days after
enrollment: its sync gets 403, certificate renewal fails, and it disappears from maps. Recovery is
`hyperspace node delete <name>` plus a fresh `relay enroll` (after removing `identity.json`).

---

## 3. Relay records and admin commands

### 3.1 Model (`core/model/model.go:577-627`, table `relay`, keyed by `node_id`)

| JSON name | Type | Meaning |
|---|---|---|
| `node_id` | string | the relay's node (MUST be in the relay tranche; FK to `node`) |
| `priority` | uint32 | lower is tried first by nodes |
| `endpoints` | array of `RelayEndpoint` | where it listens (`null` when none) |
| `serves` | array of tranche ids, omitempty | tranches whose nodes may use it; empty = all (FK to `tranche`) |
| `status` | `"active"` \| `"disabled"` | |
| `created_at` | RFC 3339 | |

`RelayEndpoint`: `{"transport":"udp"|"tls","host":string,"port":uint16}`.

Validation (store-enforced, `model.go:607-627`, `db.go:433-456`):
- status ∈ {active, disabled}; an **active** relay needs ≥ 1 endpoint;
- every endpoint: transport `udp` or `tls`, non-empty host, port ≠ 0;
- every host passes `validate.RelayHost(host, relay_domain)` (`core/validate/validate.go:139-156`):
  an IP literal (any form `netip.ParseAddr` accepts), **or** a valid domain name strictly below
  `relay_domain` (equal to `relay_domain` is refused; names are refused entirely while
  `relay_domain` is unset). No override exists;
- `serves` has no duplicates and never contains the relay tranche;
- the node must be in the relay tranche.

Deleting a node (`hyperspace node delete`) also deletes its relay record and relay usage row
(`server/hostctl/commands.go:247-268`).

### 3.2 `relay_domain`

Deployment variable `relay_domain` (`validate.go:79-83,123-135`): optional; if set it MUST be a
valid domain, MUST NOT overlap (`Within` either way) `mesh_domain` or `gate_domain`, and MUST NOT
contain `control_host`. It is the **only** deployment variable that can change after init
(`db.go:137-147`).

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

Source: `server/coord/relay.go:113-263`, `server/coord/nodeapi.go:36,50-56,100-140`,
`relay/coordclient/coordclient.go`, `relay/engine/sync.go`, `relay/cmd/relay/main.go:300-342`.

### 4.1 Request

- Method/path: `POST /api/v1/relay/sync` on `https://<control_host>`.
- Auth: **node mTLS** with the relay's node certificate chain, exactly like node endpoints
  (`nodeAuth`, `03-node-api.md`): the chain must verify to the root; the node must exist and the
  leaf serial must be the one issued last; otherwise **401** with `node certificate required` /
  `node certificate not valid` / `node certificate revoked or node deleted`.
- Body: JSON `api.RelaySyncRequest`, at most `MaxRequestBody` = 1 MiB read; parsed with plain
  `json.Unmarshal` (unknown fields ignored). `Content-Type: application/json` is sent but not
  checked.

| JSON name | Type | Required | Meaning |
|---|---|---|---|
| `day` | string | yes | current cap day `YYYY-MM-DD` in the relay's fixed offset |
| `egress_bytes` | uint64 | yes | bytes counted today (`07` §9) |
| `cap_bytes` | uint64 | yes | configured daily cap (0 = relaying refused) |
| `cap_reached_total` | uint64 | yes | cumulative refused-at-cap frames (never resets) |
| `registrations` | int | yes | live registrations now |
| `version` | string | yes | relay software version (e.g. `v0.2.0`) |
| `known_version` | uint64 | yes | `version` of the last `RelaySyncResponse` the relay applied; 0 = none since process start |

Example:

```json
{"day":"2026-11-20","egress_bytes":512340,"cap_bytes":1000000000,"cap_reached_total":0,"registrations":3,"version":"v0.2.0","known_version":0}
```

### 4.2 Processing order (coordinator MUST)

1. If the certificate identity's owner or tranche differs from the store (`strict` false) →
   **409** `{"error":"node identity changed; renew the node certificate"}`.
2. If the ticket key does not exist → **503** `{"error":"relay ticket key not ready"}`.
3. Malformed JSON → **400** `{"error":"malformed request"}`.
4. If the caller is not an **active relay-tranche node** (node exists, in the relay tranche, and
   `Active`: node status `active`, `key_expires_at` in the future, owner active) → **403**
   `{"error":"only active relays may sync as relays"}`. The relay **record** status does not
   matter here (a disabled relay record still syncs, with `enabled:false`).
5. Record the usage report (§4.5).
6. Long-poll loop (deadline `LongPoll`, default `api.DefaultLongPoll` = 55 s):
   - compute the relay's configuration (§4.4) from a consistent store view; if the caller is no
     longer an active relay → **403** `{"error":"relay is no longer active"}`;
   - compute its version (§4.4); if `version ≠ known_version` → **200** with the configuration;
   - else wait for any store commit (then recompute), the deadline (→ **204**, empty body), or the
     client going away (no response).

Error bodies are `{"error": "<text>"}` with `Content-Type: application/json` (`nodeapi.go:40-48`).

### 4.3 Response (200)

`api.RelaySyncResponse` (`core/api/api.go:273-281`):

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `ticket_key` | string | std base64 of the 32-byte Ed25519 public key | key tickets are signed with |
| `denylist` | array of string | std base64 of 32-byte WireGuard keys, sorted bytewise ascending; `[]` (never `null`) when empty | keys to refuse (§6) |
| `enabled` | bool | | relay record exists and `status == "active"` |
| `version` | uint64 | never 0 | version of this configuration |

Example:

```json
{"ticket_key":"Hk3m3l0v2u8Yc3Wq7j1oWvJ0yq0aF8Xk2f0bM9Q4c1E=","denylist":["kq7Cw0n2s6m1xY8b3V9z0aQ4r5t6u7w8y9A0B1C2D3E="],"enabled":true,"version":48213}
```

### 4.4 Configuration and versions (coordinator)

- Configuration = (ticket public key, sorted denylist, enabled). Its digest is FNV-1a 64 over
  `ticket_key || enabled byte (0/1) || for each denylist key: uint32 BE length || key`
  (`relay.go:172-179`). The digest is internal; only the resulting `version` is on the wire.
- Version rule (`relay.go:182-199`), per relay, in coordinator memory: if the digest equals the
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
`version ≠ 0`; a changed configuration gets a version different from (v0.2.1: greater than) any
the relay may hold; an unchanged configuration within one process keeps its version.

### 4.5 Usage persistence (coordinator)

`recordRelayUsage` (`relay.go:128-152`) keeps the latest report per relay in memory with
`last_seen = now`, and writes it to the store table `relayusage` (`db.RelayUsageRow`:
`{"node_id","report":<RelaySyncRequest>,"at"}`, `db.go:52-58,389-393`, actor = the node,
action `relay.usage`) when any of these holds:

- there is no earlier in-memory report for this relay (first report since process start);
- `day` changed;
- `cap_reached_total` changed;
- at least `relayUsagePersistEvery` = **1 hour** since the last persist.

Persist failures are logged and ignored. `RelayUsages` merges persisted rows with the live
in-memory reports (live wins) for `relay list`/`show`.

**Interop note:** each persist is a store commit, which bumps the global map version, so every
node receives a new network map (with new tickets, causing all clients to re-register with all
relays, `07` §11.2). A relay at its cap changes `cap_reached_total` between syncs and triggers a
persist on every sync.

### 4.6 Relay client behaviour (`relay/engine/sync.go`, `relay/cmd/relay/main.go:300-342`)

- HTTP client: TLS ≥ 1.2, system roots plus the optional `--ca` file; client certificate =
  current relay identity (re-read per **new** handshake only; see the interop note below);
  HTTP/2 attempted; idle pooled connections kept 90 s; response-header timeout
  `DefaultLongPoll + 15 s` = 70 s; overall timeout `+20 s` = 75 s; responses read up to 4 MiB
  (`coordclient.go:36-63,88`).
- Loop:
  - **204** → poll again immediately (backoff reset to 5 s);
  - **200** → apply (§7); wait `30 s − elapsed` (`SyncInterval`) if nothing changed, **1 s** if
    the configuration changed; cache the configuration to `config.json`;
  - **409** → renew the certificate (`POST /api/v1/node/renew`) and retry once in the same attempt;
  - any other error (401, 403, 400, 503, transport) → keep serving on the cached configuration,
    back off 5 s, doubling to 60 s.
- The relay MUST keep forwarding on its cached configuration while the coordinator is unreachable
  or refusing (tickets still expire, bounding the damage).
- After a successful renewal a relay MUST make its next coordinator request on a **new** TLS
  connection presenting the new chain (e.g. close idle pooled connections), because the
  coordinator retires the old serial at once (`03` §7 step 5) and answers 401 on any connection
  still authenticated with it.

**Interop note (renewal on a pooled connection):** the v0.2.1 relay does not do this. Its HTTP
client keeps the HTTP/2 connection the renewal itself was made on, and the client certificate is
chosen only at handshake time, so every later sync and renewal on that connection presents the
retired certificate and gets **401** `node certificate revoked or node deleted`
(`relay/coordclient/coordclient.go:52-62`, `relay/cmd/relay/main.go:271-316`,
`server/coord/nodeapi.go:124-133`; reproduced with the snapshot's `coordclient`: after the
certificate callback switches, requests on the pooled connection still carry the old serial). The 409 path's immediate retry fails the same way. Because the sync
back-off never exceeds 60 s and idle connections are kept 90 s (coordinator `IdleTimeout` 2 min),
the connection is normally never retired, so a v0.2.1 relay loses coordinator contact after its
first renewal (about 4 days after its certificate was issued) until the process restarts or the connection breaks for
another reason (coordinator restart, network error). It keeps forwarding on the cached
configuration, and nodes keep accepting its listener certificate (the renewed one) until that
expires 7 days later. A replacement coordinator MAY close the connection after answering a
successful renewal (HTTP/2 GOAWAY or `Connection: close`) so v0.2.1 relays recover; it MUST NOT
relax the serial check.

**Interop note:** a relay whose **node** was disabled or quarantined gets 403 and keeps forwarding
on its cached configuration (until registrations' tickets expire), but nodes stop receiving it in
their maps. To stop a relay from forwarding at once, use `hyperspace relay disable` (sent as
`enabled:false`).

Note: docs/relay.md says "relay/sync every 30 s (long-poll)"; v0.2.1 long-polls back to back and
uses the 30 s pacing only when the coordinator answers 200 without a change.

---

## 5. Relay ticket key lifecycle

- **Creation:** an Ed25519 key with purpose `relay-ticket`, no tranche, stored in the `key`
  table, its 32-byte seed sealed with the KEK (like the route-assertion key), created by
  `EnsureRelay` at init or at the first start of a coordinator that has none (`relay.go:47-60`,
  `server/ca/ca.go:49-51,92-102,267-272,490-508`).
- **Use:** the coordinator signs each node's ticket bundle in `BuildNetMap` (§6.2) and sends the
  public key in every relay sync response. If the key is missing, maps carry no `tickets` and relay
  sync returns 503.
- **Signature:** `sig = Ed25519(ticket_key, payload)` over the raw JSON bytes of `api.Tickets`
  (Go `json.Marshal` field order `src_node, src_key, dsts, issued, expires`), no context string.
- **Rotation:** v0.2.1 has **no rotation command or schedule**; the key lives forever. Relays pin
  whatever 32-byte key the latest sync returns and record when it first appeared
  (`ticket_key_since`). If the key ever changed, registrations made with the old key stay until
  expiry, new registrations need maps signed with the new key, and relays refuse old-key tickets
  (`bad ticket signature`). There is no overlap window.

---

## 6. Denylist, relays and tickets in node maps

### 6.1 Denylist (`relay.go:154-180`)

The denylist sent to every relay = WireGuard public keys of all nodes that are **not Active and
not in the relay tranche**, sorted bytewise. Not Active = node status ≠ `active` (disabled,
quarantined, …), or `key_expires_at ≤ now`, or owner not `active` (e.g. suspended)
(`core/policy/policy.go:122-131`). Relay nodes are never denylisted (their WireGuard keys are
throwaway). Changes reach waiting relays within moments (the long-poll wakes on the commit; test
`TestRelaySync`). Note the long-poll wakes only on store commits, so a key expiring by time alone
is reflected at the next sync answer (≤ 55 s plus pacing).

### 6.2 Relays and tickets in `NetMap` (`netmap.go:64-170`)

For a node that is **Active** (otherwise the map is quarantined: no peers, **no relays, no
tickets**):

- `relays` = relay records with `status == "active"` whose node is Active, and whose `serves` is
  empty or contains the receiving node's tranche id; sorted by `priority` ascending, then `name`
  ascending. Each entry: `{"name": node name, "node_id", "identity": "<name>.relay.<mesh_domain>",
  "priority", "endpoints": [{"transport","host","port"}...]}` (`api.Relay`, `api.go:188-203`).
  Omitted (`omitempty`) when empty.
- `tickets` = `SignedTickets` over `Tickets{src_node: self id, src_key: self WG key, dsts: the
  WG keys of exactly the peers in this map (in peer order; includes reply-only peers), issued:
  now, expires: the map's lease_expires (= issued + 24 h, `NetMapLeaseValid`)}`. `dsts` is `[]`
  when there are no peers; the bundle is present whenever the ticket key exists (even with no
  relays).
- Clients MUST hand these to the relay protocol unchanged (`07` §5.2) and MUST NOT use relays or
  tickets from a quarantined or lease-expired map (`daemon.go:449-453`).

`serves` is enforced only here (coordinator side); relays do not know tranches.

Example `relays` entry:

```json
{"name":"aws","node_id":"q3v7x2k6m4n5p6r7s2t3u2w3xy","identity":"aws.relay.mesh.example.net","priority":10,
 "endpoints":[{"transport":"udp","host":"aws.relay.example.net","port":41900},
              {"transport":"tls","host":"aws.relay.example.net","port":443}]}
```

---

## 7. Applying a sync response (relay MUST)

`engine.Apply` (`relay/engine/engine.go:156-206`):

1. If `ticket_key` is exactly 32 bytes and differs from the current key, install it and set
   `ticket_key_since = now`; a key of any other length is ignored (the old one is kept).
2. Set `enabled`.
3. Replace the denylist with the 32-byte entries (others ignored), and **immediately drop** every
   registration whose key is now denylisted (closing its TLS connection).
4. Remember `version` as `known_version` for the next request.
5. Report "changed" iff the cached form (`config.json` content without `synced_at`) changed.

Effects of the configuration: `enabled:false` → Data refused with `Denied` (registrations and Echo
still work); no ticket key → registrations refused (`07` §5.3).

---

## 8. Relay state directory

Default `/var/lib/relay` (`relay/state/state.go:29-30`), overridable by `--state` or
`RELAY_STATE`. Directory mode 0700, files 0600, every write atomic: temp file `.<name>.*` in the
directory, fsync, rename, directory fsync (`state.go:138-197`). JSON, two-space indented, trailing
newline.

| File | Written by | Content |
|---|---|---|
| `identity.json` | `relay enroll`, certificate renewal | `server` (coordinator URL), `ca_file` (omitempty), `name`, `node_id`, `fqdn`, `identity_key` (base64 PKCS#8 ECDSA P-256), `cert_chain` (array of base64 DER: leaf, intermediate), `root_ca` (base64 DER, pinned at enrollment), `coordinator_key` (base64), `enrolled_at` |
| `usage.json` | `relay serve` (every 5 s if changed, at exit) | `day`, `bytes`, `cap_reached_total` (`07` §9) |
| `config.json` | `relay serve`, after each 200 sync | `ticket_key` (omitempty), `ticket_key_since` (omitzero), `denylist` (omitempty), `enabled`, `synced_at` (omitzero) |
| `status.json` | `relay serve`, every 5 s and at exit | informative, for `relay status` (below) |

On start, `relay serve` loads `identity.json` (required: "not enrolled: run relay enroll …"),
`usage.json` and `config.json` (both optional) and serves at once on the cached configuration.

`status.json` (informative; `state.go:106-136`): `written`, `version`, `name`, `fqdn`, `udp`,
`tls`, `day`, `relay_egress_bytes_today`, `relay_egress_cap_bytes`, `relay_cap_reached_total`,
`enabled`, `ticket_key_known`, `ticket_key_since`, `denylisted` (count), `last_sync_attempt`,
`last_sync_ok`, `last_sync_error`, `cert_not_after`, `registrations` (array of `{node_id, key
(base64 WG key), udp, last_seen, expires}`, sorted by node id).

---

## 9. Relay binary: commands, flags, environment, service

`relay <command>` (`relay/cmd/relay/main.go:41-81`); errors print `relay: <err>` and exit 1;
usage errors exit 2.

| Command | Flags (env default) | Notes |
|---|---|---|
| `enroll` | `--server URL` (required), `--name NAME` (required), `--state DIR` (`RELAY_STATE`, else `/var/lib/relay`), `--ca FILE` (extra PEM CA for the control host's TLS cert) | §2.1 |
| `serve` | `--state DIR` (`RELAY_STATE`), `--udp ADDR` (`RELAY_UDP`, else `:41900`), `--tls ADDR` (`RELAY_TLS`, else `:443`) | env `RELAY_DAILY_CAP` (default `1GB`), `RELAY_DAY_UTC_OFFSET` (default `+09:00`); stops on SIGINT/SIGTERM |
| `status` | `--state DIR`, `--json` | reads `status.json`; "status is stale" if older than 30 s; ends with Prometheus-style lines `relay_egress_bytes_today N`, `relay_egress_cap_bytes N`, `relay_cap_reached_total N`, `relay_registrations N` |
| `install` | `--bin PATH` (default `/usr/local/bin/relay`), `--state DIR` (default `/var/lib/relay`) | Linux + root only; needs an existing system user `relay`; copies itself to `--bin`, writes `/etc/relay/relay.env` (if absent) and `/etc/systemd/system/relay.service`, chowns the state dir to `relay`, `systemctl daemon-reload` + `enable`; restarts the service if already enrolled |
| `version` / `--version` | | prints `relay <version>` |

An environment variable set to the empty string counts as unset (`envOr`, `main.go:83-88`).

`serve` runtime duties (`main.go:185-396`):
- UDP and TCP listeners; a listener failure stops the process.
- Maintenance every 5 s (sweep expired registrations, flush usage), status file every 5 s.
- Coordinator sync loop (§4.6).
- **Certificate renewal:** checked at start and hourly; renews via `POST /api/v1/node/renew` with
  the same identity key when fewer than **3 days** remain (node certificates live 7 days), and on
  a 409 from relay sync. The new chain is saved to `identity.json` (FQDN updated from the leaf's
  first DNS SAN) and used for new TLS handshakes on both the relay listener and the coordinator
  client.

Systemd unit (informative; `install.go:21-80`): `User=relay`, `EnvironmentFile=-/etc/relay/relay.env`,
`Environment=RELAY_STATE=<dir>`, `ExecStart=<bin> serve`, `Restart=always`, `RestartSec=2`,
`AmbientCapabilities=CAP_NET_BIND_SERVICE` (TLS on 443), `ProtectSystem=strict`,
`ReadWritePaths=<dir>`, plus standard hardening. The env file written by `install`:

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

- Coordinator migration: a v0.2.1 coordinator started on a store created by v0.1.x creates the
  relay tranche, its intermediate and the ticket key on start (idempotent, `main.go:283-287`;
  test `TestRelayMigration`). Tranche rows written before milestone 8 may carry an obsolete
  `may_relay_for` field; it is ignored on load and dropped on the next write
  (`model.go:276-278`).
- v0.1.x clients ignore `relays`/`tickets` in maps; relays never see them. A v0.1.x coordinator
  has no relay sync endpoint (a v0.2.1 relay pointed at it gets errors and never learns a ticket
  key, so it refuses all registrations).

---

## 11. Interop notes and docs/code differences (summary)

- **Interop note:** relay nodes' keys expire 90 days after enrollment with no extension path
  (§2.2).
- **Interop note:** every relay usage persist bumps every node's map (§4.5).
- **Interop note:** disabling a relay's node (vs. its relay record) doesn't stop forwarding on the
  cached configuration (§4.6).
- **Interop note:** `relay list` shows cap 0 as `unlimited` (§3.3).
- **Interop note:** after a certificate renewal the v0.2.1 relay keeps using its pooled
  coordinator connection with the retired certificate and gets 401 until it reconnects (§4.6).
- docs/relay.md vs v0.2.1: sync pacing (§4.6); usage flush 5 s (doc: 10 s); `relay install` also
  accepts `--state` (not in usage text).

## 12. Open questions

- Ticket key rotation procedure is undefined in v0.2.1 (§5).
- The version number values after a coordinator restart are not reproducible across
  implementations (and need not be); only the inequality rules of §4.4 are normative.
