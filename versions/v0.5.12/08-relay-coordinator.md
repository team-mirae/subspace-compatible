<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 08 — Relays and the coordinator (tranche, enrollment, records, sync, tickets, relay host)

Release: subspace **v0.5.12** (commit c0f35a3). Copyright (c) 2026, Mirae Research.

This document covers everything between a **relay** and the **coordinator**, how the coordinator
puts relays and tickets into node maps, the admin commands that configure relays, and the relay
binary's local state, flags and environment. The node ↔ relay wire protocol is in
`07-relay-protocol.md`.

Sources: `server/coord/{relay,netmap,mesh,enroll,nodeapi,renew,limits,meshtls}.go`, `server/hostctl/relay.go`,
`server/hostctl/commands.go`, `server/db/db.go`, `server/ca/ca.go`, `core/model/model.go`,
`core/policy/policy.go`, `core/validate/validate.go`, `core/api/{api,coordtls}.go`,
`relay/cmd/relay/{main,install}.go`, `relay/{state,coordclient,engine}/*.go`, `docs/relay.md`.
Tests: `server/coord/relay_test.go`, `server/hostctl/relay_test.go`, `relay/coordclient/
coordclient_test.go`, `relay/engine/{sync,revoke,serves}_test.go`.

Changes since v0.2.1 in this chapter: relays authenticate the coordinator by the **pinned mesh
root** only (§4.6); relay sync carries **`revoked_serials`** (§4.3, §7); enrollment shows and
checks a **coordinator fingerprint** (§2.1); new relay setting `RELAY_NODE_SHARE` (§9).

Changes since v0.5.0 in this chapter: relay sync is **rate limited**, a bad `day` is refused and
usage commits are spaced (v0.5.6; §4.1, §4.2, §4.5); a relay **reconnects after renewing**, so
the "relays lose the coordinator after their first renewal" hazard is fixed, and `relay enroll`
**refuses a coordinator that sends no fingerprint** and takes `--fingerprint` (v0.5.7; §4.6,
§2.1); and in v0.5.8: the pinned coordinator connection is **TLS 1.3 only** (§4.6); relay sync
carries **`serves`** and its **`version` is a digest** (§4.3, §4.4); the denylist holds
**deleted nodes' keys** for 24 h (§6.1); maps carry **`relay_tickets`** (one bundle per relay,
naming it) and **`relays[].serves`** (§6.2); usage commits no longer re-send maps (§4.5); a
relay's keys can be extended with `hyperspace node reauthorize` (§2.2); new relay setting
`RELAY_REQUIRE_BIND_CHECK` (§9).

Changes in v0.5.11 in this chapter: the ticket key can be **rotated** (`hyperspace relay
rotate-ticket-key`), relay sync carries **`previous_ticket_keys`** while a rotation overlaps, and
relays drop registrations made under a key no longer listed (§3.3, §4.3, §5, §7); the ticket key
is part of the **map digest**, so a rotation sends every node a new map (§6.2); the
**denylist and revoked serials are scoped** to the tranches the relay serves (§6.1); **one
waiting relay sync per relay** (§4.2); `relays[].serves` in a node's map lists only the tranches
**that node sees** (§6.2); a relay refuses a bundle **older** than one already registered for the
same key (§7); new relay setting `RELAY_REFUSE_ANY_RELAY_TICKETS`, and `RELAY_NODE_SHARE` counts
**per owner** (§7, §9).

---

## 1. The relay tranche

### 1.1 Definition (coordinator)

There is exactly one built-in relay tranche per deployment (`server/coord/relay.go:50-98`,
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
`hyperspace init` (`server/cmd/hyperspace/main.go:171-173`) and, as an **idempotent migration**,
at every coordinator start for stores that predate relays (`server/cmd/hyperspace/main.go:308-312`).
Once the tranche exists, a missing or expiring intermediate is rotated like any other tranche's
(`server/coord/relay.go:73-75`; see `01-pki.md`).

### 1.2 Consequences (coordinator MUST)

- Relay-tranche nodes are **not mesh peers**: they never appear in any node's `peers`, `inbound`,
  `dns`, `search_domains`; no flow, pinhole or route involves them (`core/policy/policy.go:186-191,
  341,371`; `server/coord/mesh.go:59-63`).
- A relay-tranche node calling `POST /api/v1/node/sync` gets **403** `{"error":"relays are not
  mesh peers; use /api/v1/relay/sync"}` (`server/coord/nodeapi.go:181-195`); `BuildNetMap`
  refuses relays (`server/coord/netmap.go:134-136`).
- Relays get no service certificates (`server/coord/nodeapi.go:517-519`, "relays get no service
  certificates").
- Observations reported by relays are not used as peer candidates (`server/coord/netmap.go:370`).
- A relay's FQDN (its identity) is `<name>.relay.<mesh_domain>` (`server/coord/netmap.go:33-37`).

### 1.3 The service user `svc-relay`

Every relay node is owned by the user `svc-relay` (`server/db/db.go:138-140`), created on demand
when the first relay enrollment is approved (`server/coord/relay.go:141-159`):

| Field | Value |
|---|---|
| `username` | `svc-relay` |
| `display_name` | `relay service user (no sign-in)` |
| `status` | `active` |
| `roles` | exactly `["member"]` (never admin; store-enforced, `server/db/db.go:719-722`) |
| `enroll_tranches` | contains the relay tranche id (added if missing) |

Store invariants (`server/db/db.go:361-362,455-456,723-734,869-870`): `svc-relay` can't have credentials
or register keys (so it can never sign in); it may only have the relay tranche in
`enroll_tranches`, and no other user may; nodes in the relay tranche are owned by `svc-relay` and
`svc-relay` owns nothing else. Suspending `svc-relay` would make every relay inactive (§6).

---

## 2. Relay enrollment

Relays use the ordinary device-code enrollment (`02-enrollment-and-web.md`,
`POST /api/v1/enroll/start` and `/poll`) with these specifics.

### 2.1 Relay side (`relay enroll`, `relay/cmd/relay/main.go:95-185`)

1. `--server` and `--name` are required; `--name` MUST be a valid DNS label (`validate.Label`).
2. Refuses if `<state>/identity.json` already exists ("already enrolled as …").
3. Generates an ECDSA P-256 identity key, plus a **throwaway** X25519 WireGuard key and ML-KEM-768
   key (public halves only are sent; private halves are discarded, since a relay is never a mesh
   peer, but `EnrollStart` requires valid keys).
4. Sends `api.EnrollStart` with: `name`, `tranche: "relay"`, `os` = GOOS, `arch` = GOARCH,
   `client_version` = relay version, `datapath: "relay"`, `wg_public_key` (32 B),
   `mlkem_static` (1184 B), `identity_key` (PKIX DER), `sig` (ASN.1 ECDSA over SHA-256 of
   `SigningBytes()`), with a 20 s timeout.
   This first contact uses the **public web PKI** for `control_host` (system roots plus the
   optional `--ca` file; the client offers TLS ≥ 1.2, a v0.5.8+ coordinator accepts TLS 1.3 only,
   §4.6; `coordclient.New`, `relay/coordclient/coordclient.go:59-82`).
5. **Changed in v0.5.7:** the response MUST carry a non-empty `fingerprint`; without one the
   relay refuses with `the coordinator sent no fingerprint to compare with the approval page: not
   enrolling` and does not poll. With `--fingerprint F` (new in v0.5.7) the fingerprint sent MUST
   equal `F` after both are reduced to their hex digits in upper case (separators and case are
   ignored), else `the coordinator's fingerprint is <sent>, not the expected <F>: not enrolling`
   (`api.CheckShownFingerprint`, `core/api/coordtls.go:69-90,103-113`). (v0.5.0–v0.5.6 relays
   printed the fingerprint only if one was sent and enrolled without one.)
6. Prints the verification URL and user code and the line `The approval page must show the same
   coordinator fingerprint:  <fingerprint>`; polls `/api/v1/enroll/poll` every `max(interval,1)`
   seconds until `expires_at`: `202` = pending, transport errors = keep polling, any other
   non-200 = fail (`relay/coordclient/coordclient.go:180-203`).
7. On success checks the result against the fingerprint it printed
   (`api.CheckEnrollFingerprint`, `core/api/coordtls.go:92-101,115-139`: SHA-256 over
   `"subspace coordinator fingerprint v1\x00" ‖ u32be(len root) ‖ root DER ‖ u32be(len key) ‖
   coordinator key`, first 16 bytes as eight dash-separated groups of four upper-case hex digits)
   and refuses to pin a different root/key (`coordinator fingerprint changed during enrollment
   (shown …, got …): not pinning`); then stores `identity.json` (§8) and prints the next step
   (`hyperspace relay set`). The approver must type the user code on the device page
   (`02-enrollment-and-web.md`).

A relay MUST NOT enroll with a coordinator that sends no fingerprint (v0.5.7): first contact is
authenticated by the public web PKI only, and whoever answers there could otherwise leave the
fingerprint out to switch off both the operator's comparison and the check of what is pinned.
A v0.5.12 coordinator always sends one (§2.2).

### 2.2 Coordinator side (`server/coord/enroll.go:195-321,386-528`)

- `StartEnrollment` validates as for any node (label name, `os`/`arch`/`datapath`/
  `client_version` tokens with `datapath: "relay"` allowed (`server/coord/enroll.go:170-183`),
  32-byte WG key, ML-KEM-768 key size, P-256 identity key, proof of possession) and answers with
  the coordinator `fingerprint`. Since v0.5.8 the tranche is checked for its form only at this
  step (`relay`, or any valid label), not for existence (`server/coord/enroll.go:226-233`); the
  general limits on enrollment starts are in `02-enrollment-and-web.md`.
- `ApproveEnrollment` for the relay tranche (fresh WebAuthn session required, as for all
  approvals):
  - the approving user MUST be an **admin**, else `only admins may approve relay enrollments`;
  - owner = `svc-relay` (ensured);
  - the node name MUST be unique among **all** nodes (since v0.5.8 the refusal names the taken
    name only if the approver owns the node holding it; otherwise it is the general `this
    enrollment can't be approved: …` answer, `server/coord/enroll.go:424-460`);
  - no mesh IP is allocated (`mesh_ip4` zero);
  - `key_expires_at = now + 90 days` (exposed-tranche key lifetime, `KeyLifetime`,
    `server/coord/netmap.go:469-476`);
  - `datapath` is stored as `""` (not `relay`);
  - the node certificate is issued by the relay intermediate for `<name>.relay.<mesh_domain>`;
  - a relay record `{node_id, status: "disabled", created_at}` with no endpoints, priority 0 and
    empty serves is inserted in the same transaction.
- The `EnrollResult` is the same as for any node (`node_id`, `fqdn`, `cert_chain`, `root_ca`,
  `coordinator_key`, `key_expires_at`).

**Key expiry (changed in v0.5.8).** A relay node becomes inactive 90 days after enrollment
unless its keys are re-authorized: its sync gets 403, certificate renewal fails, and it
disappears from maps. Since v0.5.8 `hyperspace node reauthorize <name> [-days N]` sets
`key_expires_at = now + N days` (default and most: the tranche's key lifetime, 90 days for the
relay tranche) (`server/hostctl/commands.go:294-298,976-1014`); `hyperspace relay show` and
`hyperspace status` say when a relay's keys have 30, 7 and 1 day(s) left or have expired
(`server/hostctl/relay.go:177-180`, `server/hostctl/commands.go:955-968,1017-1032`). A relay
whose keys had expired comes back by itself after `node reauthorize` as long as its certificate
expired no more than 30 days ago (`model.RenewGrace`, `core/model/model.go:399-402`; renewal
rules in `03-node-api.md` §7 and 03 §2.3); past that it must be deleted and enrolled again.

**Interop note:** v0.5.0–v0.5.7 coordinators have no way to extend `key_expires_at`; there the
only recovery is `hyperspace node delete <name>` plus a fresh `relay enroll` (after removing
`identity.json`).

---

## 3. Relay records and admin commands

### 3.1 Model (`core/model/model.go:790-840`, table `relay`, keyed by `node_id`)

| JSON name | Type | Meaning |
|---|---|---|
| `node_id` | string | the relay's node (MUST be in the relay tranche; FK to `node`) |
| `priority` | uint32 | lower is tried first by nodes |
| `endpoints` | array of `RelayEndpoint` | where it listens (`null` when none) |
| `serves` | array of tranche ids, omitempty | tranches whose nodes may use it; empty = all (FK to `tranche`) |
| `status` | `"active"` \| `"disabled"` | |
| `created_at` | RFC 3339 | |

`RelayEndpoint`: `{"transport":"udp"|"tls","host":string,"port":uint16}`.

Validation (store-enforced, `core/model/model.go:820-840`, `server/db/db.go:738-761`):
- status ∈ {active, disabled}; an **active** relay needs ≥ 1 endpoint;
- every endpoint: transport `udp` or `tls`, non-empty host, port ≠ 0;
- every host passes `validate.RelayHost(host, relay_domain)` (`core/validate/validate.go:180-197`):
  an IP literal (any form `netip.ParseAddr` accepts), **or** a valid domain name strictly below
  `relay_domain` (equal to `relay_domain` is refused; names are refused entirely while
  `relay_domain` is unset). No override exists;
- `serves` has no duplicates and never contains the relay tranche;
- the node must be in the relay tranche.

Deleting a node (`hyperspace node delete`) also deletes its relay record and relay usage row,
and keeps its unexpired certificates revoked through the `retiredcerts` table (01 §7)
(`server/hostctl/commands.go:248-273`). Since v0.5.8 deleting a node that is **not** a relay
also writes a tombstone that keeps its WireGuard key on every relay's denylist for 24 h (§6.1).

### 3.2 `relay_domain`

Deployment variable `relay_domain` (`core/validate/validate.go:120-124,164-176`): optional; if set it MUST be a
valid domain, MUST NOT overlap (`Within` either way) `mesh_domain` or `gate_domain`, and MUST NOT
contain `control_host`. It is the **only** deployment variable that can change after init
(`server/db/db.go:299-311`).

### 3.3 Host commands (`hyperspace <cmd>`; `server/hostctl/relay.go`)

Positional arguments may precede or follow flags (`server/hostctl/hostctl.go:96`). All writes are
audited store commits; each wakes node and relay long-polls.

| Command | Behaviour |
|---|---|
| `relay list` | table `RELAY PRIORITY STATUS SERVES ENDPOINTS DAY EGRESS/CAP USED REGISTRATIONS LAST SEEN`, sorted by priority then name; usage columns from the last report (live if synced since process start, else persisted); `-` / `never` without a report |
| `relay show <name>` | identity, node id, node status, key expiry (since v0.5.8 followed by ` (<N> days left; hyperspace node reauthorize <name>)` within 30 days of expiry, or `(EXPIRED; …)`), status, priority, serves, one `endpoint:` line each, and the last usage report (incl. `cap reached N times`, relay `version`) |
| `relay set <name> [--priority N] [--serves t1,t2\|all] [--endpoint udp:HOST:PORT]... [--endpoint tls:HOST:PORT]...` | at least one flag required. `--priority` 0..4294967295. `--endpoint` (repeatable) **replaces** the whole endpoint list (duplicates removed); `HOST` lower-cased, trailing dot removed, IPv6 in brackets; port 1..65535; each host checked with `RelayHost`. `--serves` takes tranche **names** (`all` or empty = all; stored as ids). A relay that is **fresh** (disabled with no endpoints, i.e. never configured) becomes **active** when this command sets `--priority` and it ends up with endpoints; a relay an admin disabled stays disabled. Prints `relay <name>: <status>, priority N, serves X, endpoints Y` |
| `relay disable <name>` | status → disabled |
| `relay enable <name>` | status → active; refused if the relay has no endpoints |
| `relay rotate-ticket-key [--overlap D]` (**new in v0.5.11**) | stores a new relay ticket key, which signs from then on; relays keep accepting the key before it for `--overlap` (a Go duration, 0 to 24 h; default 24 h = `api.NetMapLeaseValid`; outside that range refused). Prints `relay ticket key rotated; relays accept the old key for <D> more` or, with 0, `relay ticket key rotated; relays refuse the old key from their next sync` (§5) (`server/hostctl/relay.go:39-43,272-291`) |
| `config show` | deployment variables; `relay_domain (not set)` if empty |
| `config set relay_domain <domain>` | lower-cased, trailing dot removed, `Deployment.Check()` applied; refused if any configured relay endpoint name would fall outside the new domain |

Endpoint text form in output: `udp:host:port` / `tls:[v6]:port`, space separated, `-` when none.
Byte units in `relay list` are decimal (`GB` = 10⁹).

**Interop note:** `relay list` shows `cap_bytes = 0` as `unlimited`, but a relay with cap 0
refuses **all** relaying (`07` §9) (`server/hostctl/relay.go:131-134`).

---

## 4. `POST /api/v1/relay/sync`

Source: `server/coord/relay.go:161-422`, `server/coord/nodeapi.go:43,47-89,151-158`,
`server/coord/renew.go:185-236`, `server/coord/limits.go:65,213-244`, `server/coord/meshtls.go`,
`relay/coordclient/coordclient.go`, `relay/engine/sync.go`, `relay/cmd/relay/main.go:333-356`.

### 4.1 Request

- Method/path: `POST /api/v1/relay/sync` on `https://<control_host>`.
- Server authentication (**new in v0.3.x**, upstream finding #11): an enrolled v0.5.12 relay
  connects to `control_host` but sends the TLS SNI `hyperspace.<mesh_domain>` and accepts only a
  server certificate chaining to the mesh root it pinned at enrollment, for that name (§4.6). The
  coordinator serves that name with a mesh-root certificate on the same listener
  (`server/coord/meshtls.go`, `core/api/coordtls.go:16-67`; `01-pki.md`, `03-node-api.md`).
  Since v0.5.8 the coordinator's HTTPS listener and the relay's pinned client both speak
  **TLS 1.3 only** (§4.6).
  A coordinator started with `-node-api-mesh-only` answers relay sync (and every enrolled-node
  API call) that did not arrive under that SNI with **421** `{"error":"the node API is served only
  under the mesh certificate (hyperspace.<mesh_domain>); update this client"}`
  (`server/coord/meshtls.go:87-109`); by default it serves both.
- Auth: **node mTLS** with the relay's node certificate chain, exactly like node endpoints
  (`nodeAuth`, `03-node-api.md`): the chain must verify to the root and the node must exist,
  else **401** with `node certificate required` / `node certificate not valid` / `node
  certificate revoked or node deleted` (`server/coord/renew.go:185-236`). **Changed in v0.5.8**
  (details in 03 §2.3): the
  certificate that authenticates is the one issued last, **or the one the last renewal was asked
  with** until the new one is first used plus one minute (or it expires); any other certificate
  of the node that is still on record, an expired current/previous one (up to 30 days), or a
  retired one gets **409** `{"error":"this node certificate is expired or superseded; renew the
  node certificate"}` here and is accepted only by `/api/v1/node/renew`; a certificate not on
  record for the node gets 401 (`server/coord/renew.go:113-155`). Up to v0.5.7 only the
  last-issued serial authenticated and everything else was 401.
- Rate limit (**new in v0.5.6**): per relay node id, a bucket of 30 requests refilled at one per
  2 s (`limitRelaySync`, `server/coord/limits.go:65`), checked after authentication and before
  anything else; when empty the answer is **429** `{"error":"too many requests; try again in
  <N>s"}` with `Retry-After: <N>` (`server/coord/limits.go:213-244`,
  `server/coord/nodeapi.go:153-160`). A relay that long-polls back to back stays far below it.
  (v0.5.0–v0.5.5 did not rate limit relay sync.)
- Body: JSON `api.RelaySyncRequest`, at most `MaxRequestBody` = 1 MiB read; since v0.5.8 it
  must arrive within **15 s** of the handler starting, else the request fails as malformed
  (`server/coord/nodeapi.go:57-89`); parsed with plain `json.Unmarshal` (unknown fields
  ignored). `Content-Type: application/json` is sent but not checked.

| JSON name | Type | Required | Meaning |
|---|---|---|---|
| `day` | string | yes | current cap day `YYYY-MM-DD` in the relay's fixed offset; since v0.5.6 a non-empty value that is not a date in that form is refused (§4.2 step 5) |
| `egress_bytes` | uint64 | yes | bytes counted today (`07` §9) |
| `cap_bytes` | uint64 | yes | configured daily cap (0 = relaying refused) |
| `cap_reached_total` | uint64 | yes | cumulative refused-at-cap frames (never resets) |
| `registrations` | int | yes | live registrations now |
| `version` | string | yes | relay software version (e.g. `v0.5.12`); the coordinator keeps it only if, lower-cased, it is 1–64 characters of `a-z 0-9 . - + _`, else records `""` (`server/coord/relay.go:382`, `server/coord/enroll.go:139-158`) |
| `known_version` | uint64 | yes | `version` of the last `RelaySyncResponse` the relay applied; 0 = none since process start. The relay MUST send the value back unchanged and MUST NOT interpret it (§4.4) |

Example:

```json
{"day":"2026-11-21","egress_bytes":512340,"cap_bytes":1000000000,"cap_reached_total":0,"registrations":3,"version":"v0.5.12","known_version":0}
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
5. (**New in v0.5.6**) If `day` is non-empty and not a date `YYYY-MM-DD` → **400**
   `{"error":"day must be YYYY-MM-DD"}` (the report is stored and audited as sent).
6. Record the usage report (§4.5).
7. (**New in v0.5.11**) Take the relay's one long-poll slot: a relay has at most one waiting
   sync. A newer sync from the same relay node ends the one already waiting, which is answered
   **429** `{"error":"replaced by a newer sync from this relay"}` with `Retry-After: 1`, as for
   node sync and gate polls (`server/coord/relay.go:390-393,414-417`). A relay that polls one
   request at a time never sees it.
8. Long-poll loop (deadline `LongPoll`, default `api.DefaultLongPoll` = 55 s):
   - compute the relay's configuration (§4.4) from a consistent view of the store; if the caller
     is no longer an active relay → **403** `{"error":"relay is no longer active"}`;
   - if its `version ≠ known_version` → **200** with the configuration;
   - else wait for a store commit that changes a watched table (then recompute; since v0.5.8
     commits that only touch logs, sign-in tables, relay usage or kept renewals do not wake it),
     the instant an active node's keys (or a pinhole or route review date) expire by the clock
     (then recompute; new in v0.5.8), the deadline (→ **204**, empty body), or the client going
     away (no response).

Before step 1 come authentication (401/409) and the rate limit (429), §4.1.
Error bodies are `{"error": "<text>"}` with `Content-Type: application/json`
(`server/coord/nodeapi.go:47-55`).

### 4.3 Response (200)

`api.RelaySyncResponse` (`core/api/api.go:430-457`):

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `ticket_key` | string | std base64 of the 32-byte Ed25519 public key | key tickets are signed with |
| `previous_ticket_keys` | array of string, **omitted when empty** (**new in v0.5.11**) | std base64 of 32-byte Ed25519 public keys; v0.5.12 sends at most one | retired ticket keys whose bundles are still accepted while a rotation overlaps (§5, §7) |
| `denylist` | array of string | std base64 of 32-byte WireGuard keys, sorted bytewise ascending, no duplicates; `[]` (never `null`) when empty | keys to refuse (§6.1); since v0.5.11 only of nodes in the tranches the relay serves |
| `revoked_serials` | array of string, **omitted when empty** (**new in v0.3.x**) | lower-case hex certificate serials (Go `SerialNumber.Text(16)`, no leading zeros), sorted ascending, no duplicates | node certificates to refuse at registration and drop (§6.1, `07` §5.3) |
| `enabled` | bool | | relay record exists and `status == "active"` |
| `serves` | array of string, **omitted when empty** (**new in v0.5.8**) | tranche **ids** (the same ids node certificates carry), sorted ascending | tranches whose nodes this relay may carry traffic for; absent or empty = all (§7, `07` §5.3) |
| `version` | uint64 | never 0 | version of this configuration: an opaque value to compare for equality only (§4.4) |

Example:

```json
{"ticket_key":"Hk3m3l0v2u8Yc3Wq7j1oWvJ0yq0aF8Xk2f0bM9Q4c1E=","denylist":["kq7Cw0n2s6m1xY8b3V9z0aQ4r5t6u7w8y9A0B1C2D3E="],"revoked_serials":["5d1f3a9c0e5d7b2a4c8e6f10b3a7c921"],"enabled":true,"serves":["h4k2m6n3p5q7r2s4t6v2w3x5ya"],"version":11382904471120346021}
```

A v0.2.x relay ignores `revoked_serials`, and a relay before v0.5.8 ignores `serves` (unknown
JSON fields): such a relay accepts registrations from nodes of any tranche, so for it `serves`
is enforced only by leaving it out of other tranches' maps (§6.2), as before v0.5.8. A relay
before v0.5.11 ignores `previous_ticket_keys` and accepts bundles under `ticket_key` only (§5).

**Interop note (v0.5.11 scoping with older relays):** the scoped denylist and revoked serials
(§6.1) are correct only for a relay that enforces `serves` (v0.5.8 or later). A relay before
v0.5.8 configured with a non-empty `serves` accepts nodes of every tranche but is told only the
denylisted keys and revoked serials of the tranches it serves, so a quarantined, disabled or
deleted node of another tranche that registers there with still-valid tickets is not refused by
it. Upgrade relays before giving them a `serves` list.

**Interop note:** `version` uses the full uint64 range since v0.5.8. A relay implementation MUST
parse it as an unsigned 64-bit integer (not a float or signed integer) and echo it exactly.

### 4.4 Configuration and versions (coordinator)

- Configuration = (ticket public key, enabled, sorted denylist, revoked serials, serves,
  previous ticket keys) (`relayConfig` and `buildRelayConfig`, `server/coord/relay.go:204-316`).
  Since v0.5.11 a coordinator computes each relay's configuration once per mesh view and set of
  ticket keys and reuses it for every wake-up of the long-poll (informative,
  `server/coord/relay.go:203-243`).
- **Version rule (changed in v0.5.8).** `version` is a digest of the configuration's content:
  the first 8 bytes, big-endian, of SHA-256 over

  ```
  u32be(32) ‖ ticket_key ‖ u32be(1) ‖ enabled byte (0/1)
  ‖ u32be(count) ‖ for each denylist key:    u32be(len) ‖ key
  ‖ u32be(count) ‖ for each revoked serial:  u32be(len) ‖ serial (ASCII hex)
  ‖ u32be(count) ‖ for each serves entry:    u32be(len) ‖ tranche id (ASCII)
  [ ‖ u32be(count) ‖ for each previous ticket key: u32be(len) ‖ key ]   (v0.5.11; only when non-empty)
  ```

  with 0 replaced by 1 (`relayConfigVersion`, `server/coord/relay.go:318-361`). The same
  configuration therefore has the same version in every coordinator process, and versions do
  **not** grow: a relay MUST compare `version` for equality only and MUST NOT assume ordering.
- `known_version = 0` never equals a current version, so a relay's first sync after starting is
  always answered at once.
- After a coordinator restart an unchanged configuration has the version the relay already
  holds, so the relay's sync is held (204 at the deadline), not answered with a redundant 200.
- The previous-keys part is appended only when the list is non-empty, so a configuration without
  previous keys has the same version under v0.5.10 and v0.5.11: upgrading the coordinator does
  not by itself answer every waiting relay.

**Interop note (v0.5.0–v0.5.7 coordinators):** there the version was a per-relay counter kept in
coordinator memory (reuse while an FNV-1a digest of the configuration was unchanged, else
`max(store sequence, previous + 1)`). After a restart the first sync of each relay got a new
number and an immediate 200 even if nothing changed, and upstream found that a version could
come out equal to one the relay held for an **earlier** configuration, leaving the relay on a
stale denylist until the next change. Relays MUST tolerate both behaviours.

A from-scratch coordinator need not reproduce the digest; it MUST ensure: `version ≠ 0`; a
changed configuration never gets a version the relay may hold for a different configuration
(across coordinator restarts too); an unchanged configuration keeps its version at least within
one process.

Note: revoked serials leave the list when the certificate's `not_after` passes and tombstoned
keys leave the denylist when the tombstone ends (§6.1); both change the configuration without a
store commit, and a waiting relay sees them at its next answer (long-poll deadline, any watched
commit, or a key-expiry instant). A node's keys expiring by the clock wakes the long-poll at
that instant (v0.5.8; §4.2). The end of a ticket-key overlap (§5) is likewise not a wake-up:
relays learn that the previous key is gone at their next answer, at most one long-poll (55 s)
later.

### 4.5 Usage persistence (coordinator)

`recordRelayUsage` (`server/coord/relay.go:178-202`) keeps the latest report per relay in memory
with `last_seen = now`, and writes it to the store table `relayusage` (`db.RelayUsageRow`:
`{"node_id","report":<RelaySyncRequest>,"at"}`, `server/db/db.go:142-148,558-565`, actor = the
node, action `relay.usage`) when any of these holds:

- there is no earlier in-memory report for this relay (first report since process start);
- at least `relayUsagePersistEvery` = **1 hour** since the last persist;
- `day` or `cap_reached_total` changed **and** at least `relayUsagePersistMin` = **1 minute**
  has passed since the last persist (the spacing is new in v0.5.6; before it every such change
  was written at once) (`server/coord/relay.go:27-35`).

Persist failures are logged and ignored. `RelayUsages` merges persisted rows with the live
in-memory reports (live wins) for `relay list`/`show` (`server/coord/relay.go:161-176`).

**Changed in v0.5.8:** the `relayusage` table is not watched, so a usage persist no longer
changes any node's map or wakes any long-poll (`server/db/db.go:558-565`,
`server/store/store.go:432-443`).

**Interop note (v0.5.0–v0.5.7 coordinators):** there each persist was a store commit that bumped
the global map version, so every node received a new network map with new tickets and
re-registered with every relay (`07` §11.2); a relay refusing frames at its cap changed
`cap_reached_total` between syncs and triggered that on every sync (once a minute from v0.5.6).
Clients MUST tolerate such map churn from older coordinators.

### 4.6 Relay client behaviour (`relay/engine/sync.go`, `relay/cmd/relay/main.go:257-382`)

- HTTP client (`coordclient.NewPinned`, `relay/coordclient/coordclient.go:84-116`;
  `core/api/coordtls.go:46-67`): dials `identity.json`'s `server` URL (`https://<control_host>`)
  with **TLS 1.3 only** (changed in v0.5.8; v0.3.x–v0.5.7 relays offered TLS ≥ 1.2: with 1.2 the
  node certificate, which names the relay, its owner and tranche, crosses in clear), **SNI and
  verified name `hyperspace.<mesh_domain>`**, and the pinned `root_ca` as the **only** trusted
  root (system roots and the `--ca` file are not used after enrollment). `<mesh_domain>` is the
  single permitted DNS domain of the pinned root's name constraints; a root without exactly one
  is refused and the relay does not start. Client certificate = current relay identity (read at
  each **new** handshake); HTTP/2 attempted; idle pooled connections kept 90 s; dial timeout
  30 s; response-header timeout `DefaultLongPoll + 15 s` = 70 s; overall timeout `+20 s` = 75 s;
  responses read up to 4 MiB (`relay/coordclient/coordclient.go:97-116,141`).
- TCP keep-alive on the coordinator connection (new in v0.5.8): first probe after 45 s of
  silence, then every 45 s, the connection given up after 4 unanswered probes
  (`relayproto.TCPKeepAlive`, `core/relayproto/relayproto.go:63-68`;
  `relay/coordclient/coordclient.go:107-110`). Informative.
- A relay MUST NOT authenticate the coordinator by the public web PKI after enrollment: the ticket
  key, denylist, revoked serials, serves and renewed certificates all arrive over this channel.
- Loop (`RunSync`, `relay/engine/sync.go:25-71`):
  - **204** → poll again immediately (backoff reset to 5 s);
  - **200** → apply (§7); wait `30 s − elapsed` (`SyncInterval`) if nothing changed, **1 s** if
    the configuration changed; cache the configuration to `config.json`;
  - **409** → renew the certificate (`POST /api/v1/node/renew`) and retry once in the same attempt;
  - **401** (new in v0.5.7; also after the 409 retry) → open a new coordinator connection (below)
    and retry once in the same attempt (`relay/cmd/relay/main.go:333-356`);
  - any other error (403, 400, 429 including the v0.5.12 "replaced" answer of §4.2, 503, a second
    401, transport) → keep serving on the cached configuration, back off 5 s, doubling to 60 s.
    `Retry-After` is not read.
- The relay MUST keep forwarding on its cached configuration while the coordinator is unreachable
  or refusing (tickets still expire, bounding the damage).
- After a successful renewal a relay MUST make its next coordinator requests on a **new** TLS
  connection presenting the new chain. **Fixed in v0.5.7:** after saving the renewed chain the
  relay replaces its HTTP client with one that has no connections and closes the old one's idle
  connections; a request in flight finishes on the old connection (`Client.Reconnect`,
  `relay/coordclient/coordclient.go:45-58`; `relay/cmd/relay/main.go:301-326`). Renewals are
  serialized (one at a time).

**Interop note (renewal on a pooled connection; v0.5.0–v0.5.6 relays):** those relays keep the
HTTP/2 connection the renewal was made on, and the client certificate is chosen only at
handshake time, so every later request on it presents the superseded certificate. How a
coordinator answers that decides what happens:

- A coordinator up to v0.5.7 answers **401** `node certificate revoked or node deleted` to
  everything but the last-issued serial, so such a relay loses coordinator contact after its
  first renewal (about 4 days after its certificate was issued) until the process restarts or
  the connection breaks; it keeps forwarding on its cached configuration.
- A v0.5.8+ coordinator accepts the certificate a renewal was asked with until the new one is
  first used (plus one minute) or it expires, then answers it **409** (§4.1). An old relay on
  its pooled connection therefore keeps syncing for up to the old certificate's remaining
  lifetime (under 3 days); once that certificate has expired it gets 409, renews (the expired
  certificate still renews for 30 days), receives **the certificate already issued** (a renewal
  asked again with the same certificate is answered with the same chain while that one is
  current), and stays on the same connection, so it then fails every sync until it restarts
  (derived from `server/coord/renew.go:28-58,113-155,286-296`; not exercised by an upstream
  test).
- A replacement coordinator MAY close the connection after answering a successful renewal
  (HTTP/2 GOAWAY or `Connection: close`) so old relays recover.

A coordinator answers a renewal that is not due (more than half the 7-day lifetime left, same
identity and name, certificate not retired) with **429** and `Retry-After`
(`server/coord/renew.go:300-333`), which does not affect relays (they renew with fewer than
3 days left), and rate limits renewals to 3 per hour per node (`server/coord/limits.go:48`).

**Interop note:** a relay whose **node** was disabled or quarantined gets 403 and keeps forwarding
on its cached configuration (until registrations' tickets expire), but nodes stop receiving it in
their maps. To stop a relay from forwarding at once, use `hyperspace relay disable` (sent as
`enabled:false`).

**Interop note (mixed versions):**
- A **v0.3.x or later relay with a v0.2.x coordinator** cannot sync or renew at all: the v0.2.x
  coordinator has no mesh-root certificate for `hyperspace.<mesh_domain>`, so every TLS handshake
  fails. The relay keeps forwarding on its cached configuration until its certificate expires
  (≤ 7 days), after which nodes refuse it. Upgrade the coordinator before the relays.
- A **v0.2.x relay with a v0.5.12 coordinator** syncs as before (SNI `control_host`, public
  certificate; Go's TLS client negotiates the TLS 1.3 the coordinator now requires) unless the
  coordinator runs with `-node-api-mesh-only`, in which case every sync and
  renewal gets 421 and the relay serves on its cache until its certificate expires. It ignores
  `revoked_serials`. Its relayproto (version 1) does not interoperate with v0.3.x clients anyway
  (`07` §13).
- A **relay before v0.5.8 with a v0.5.8+ coordinator**: ignores `serves` (§4.3) and treats the
  digest `version` like any other number (it only ever compared for inequality with what it
  holds). It accepts per-relay bundles (the `relay` field of the ticket payload is unknown JSON
  to it) and the legacy bundle alike.
- A **v0.5.8+ relay with a coordinator before v0.5.8**: gets no `serves` (serves every tranche
  of the nodes that reach it) and counter versions (§4.4); bundles name no relay and are
  accepted (§7). A replacement relay MUST accept TLS 1.3 from the coordinator side of this
  channel; a replacement **coordinator** that offers only TLS 1.2 cannot be reached by v0.5.8+
  relays or nodes.

Note: docs/relay.md says "relay/sync every 30 s (long-poll)"; v0.5.12 long-polls back to back and
uses the 30 s pacing only when the coordinator answers 200 without a change.

---

## 5. Relay ticket key lifecycle

- **Creation:** an Ed25519 key with purpose `relay-ticket`, no tranche, stored in the `key`
  table, its 32-byte seed sealed with the KEK (like the route-assertion key), created by
  `EnsureRelay` at init or at the first start of a coordinator that has none
  (`server/coord/relay.go:54-67`, `server/ca/ca.go:56-60,101-111,266-280,318-323,576-606`).
- **Use:** the coordinator signs each node's ticket bundles with the **newest** ticket key (by
  `created_at`) when a map is sent (§6.2) and sends its public key in every relay sync response.
  If there is no key, maps carry no `tickets` and no `relay_tickets`, and relay sync returns 503.
- **Signature:** `sig = Ed25519(ticket_key, payload)` over the raw JSON bytes of `api.Tickets`
  (Go `json.Marshal` field order `src_node, src_key, dsts, issued, expires`, then `relay` when
  non-empty; `core/api/api.go:344-356`), no context string. Verifiers MUST check the signature
  over the `payload` bytes as received and only then parse them (`core/api/api.go:362-373`).
- **Rotation (new in v0.5.11):** `hyperspace relay rotate-ticket-key [--overlap D]` (§3.3;
  `RotateTicketKey`, `server/coord/relay.go:100-139`) stores a new ticket key with `created_at =
  now` and `not_before = now + D`, where `not_before` here means "when the key before this one
  stops being accepted". From the commit on, the new key signs; every waiting node sync and relay
  sync is woken, and because the ticket key is part of the map digest (§6.2) every node is sent a
  new map with bundles under the new key. Until `not_before`, relay sync lists the key before the
  newest in `previous_ticket_keys` (`PreviousTicketKey`, `server/ca/ca.go:583-593`); only the
  newest key and the one before it are ever accepted, so rotating again during an overlap ends
  that overlap for the key before the previous one. There is no schedule: rotation is by hand.
- **Relays during a rotation (v0.5.11, §7):** a relay accepts a bundle that verifies under
  `ticket_key` or any key in `previous_ticket_keys`, and at each applied configuration drops every
  registration whose bundle verified under a key no longer in either. With the default overlap
  (24 h, the bundle lifetime) no node loses a registration: nodes get bundles under the new key at
  once and the old bundles expire within the overlap. With `--overlap 0` (for a key that must not
  be trusted any more) relays drop every registration made under the old key at their next sync
  and refuse old bundles, and nodes register again once their new map arrives.
- **Relays before v0.5.11** pin whatever 32-byte key the latest sync returns and record when it
  first appeared (`ticket_key_since`); they ignore `previous_ticket_keys`, keep registrations
  made with the old key until those expire, and refuse old-key bundles (`bad ticket signature`)
  from the rotation on, whatever the overlap. A node whose map has not yet arrived cannot register
  at such a relay until it does.

---

## 6. Denylist, relays and tickets in node maps

### 6.1 Denylist and revoked serials (`server/coord/relay.go:204-316`)

The denylist sent to a relay is, sorted bytewise with duplicates removed:

1. the WireGuard public keys of all nodes that are **not Active and not in the relay tranche**
   and (since v0.5.11) are in a tranche the relay serves (every tranche when its `serves` is
   empty).
   Not Active = node status ≠ `active` (disabled, quarantined, …), or `key_expires_at ≤ now`, or
   owner not `active` (e.g. suspended) (`core/policy/policy.go:144-156`). Relay nodes are never
   denylisted (their WireGuard keys are throwaway);
2. (**new in v0.5.8**) the WireGuard public keys of **deleted nodes**, for
   `api.NetMapLeaseValid` = 24 h after the deletion, unless a node that exists now holds the same
   key and (since v0.5.11) the tombstone's tranche is one the relay serves; a tombstone written
   before v0.5.11 records no tranche and goes to every relay (`server/coord/relay.go:302-311`). `hyperspace node delete` records a row in the table
   `tombstone` (`{"node_id","node_name","wg_pubkey","tranche_id","deleted_at","until"}`, with
   `tranche_id` new in v0.5.11 and omitted when empty, `until = deleted_at +
   24 h`; none for a relay node; rows past `until` are pruned at the next deletion)
   (`RetireNode`, `server/coord/netmap.go:528-554`; `server/db/db.go:160-174,572-581`). Reason
   given upstream: a deleted node is in no snapshot, so nothing else named its key, and the
   tickets it was last issued stay valid at every relay for up to a map lease.

A coordinator MUST keep a deleted node's WireGuard key on the denylist until every ticket bundle
it issued to that node has expired, and MUST NOT list a key that a currently existing, active
node holds only because an earlier node with that key was deleted.

Changes reach waiting relays within moments (the long-poll wakes on the commit; test
`TestRelaySync`). A key expiring by time alone wakes the long-poll at that instant since v0.5.8
(§4.2); up to v0.5.7 it was reflected at the next sync answer (≤ 55 s plus pacing).

`revoked_serials` (**new in v0.3.x**) is the same list the network map carries
(`revokedSerials`, `server/coord/netmap.go:489-525`; `04-netmap-and-policy.md`): for every node
that is not Active (relays included), every unexpired certificate on record for it: its current
node certificate, since v0.5.8 also its **superseded node certificates** that have not expired,
and its service certificates; plus, for every node, the serials of certificates retired before
expiry (issued for an owner, tranche or name the node no longer has) that have not yet expired;
plus (new in v0.4.0) the unexpired certificates of deleted nodes (`retiredcerts`); sorted,
duplicates removed. Serials are `SerialNumber.Text(16)` (lower-case hex). A relay matches them
against the serial of the client certificate a registration was made with (`07` §5.3, §5.5).
Certificates superseded by an ordinary renewal of an **Active** node are **not** listed (the
coordinator stops accepting them for its own API, §4.1); a renewal after a rename does list
them (new in v0.4.1, 03 §7), and since v0.5.8 `hyperspace node rename` itself retires the
node's certificates at once (`server/hostctl/commands.go:274-292`).

**Scoped to served tranches (new in v0.5.11).** For a relay with a non-empty `serves`,
`revoked_serials` leaves out the serials of the unexpired certificates of inactive nodes in
tranches the relay does not serve, unless the serial is also among a node's retired
certificates (the tranche those were issued in is not recorded). Retired certificates of nodes
that changed tranche and the certificates of deleted nodes (`retiredcerts`) go to every relay.
A relay that serves every tranche gets the full list, as before (`server/coord/relay.go:273-301`).
Reason given upstream: a relay refuses the nodes of other tranches anyway and has no need to
learn their keys. The network map's `revoked_serials` is not scoped.

### 6.2 Relays and tickets in `NetMap` (`server/coord/netmap.go:73-119,240-291`)

For a node that is **Active** (otherwise the map is quarantined: no peers, **no relays, no
tickets**; `server/coord/netmap.go:161-164`):

- `relays` = relay records with `status == "active"` whose node is Active, and whose `serves` is
  empty or contains the receiving node's tranche id; sorted by `priority` ascending, then `name`
  ascending. Each entry: `{"name": node name, "node_id", "identity": "<name>.relay.<mesh_domain>",
  "priority", "endpoints": [{"transport","host","port"}...], "serves": [...]}` (`api.Relay`,
  `core/api/api.go:322-333`). Omitted (`omitempty`) when empty.
  - `serves` (**new in v0.5.8**, omitted when empty): the **names** (not ids) of the tranches
    the relay record serves, sorted ascending; absent or empty = all. **Changed in v0.5.11:**
    only the served tranches this node sees are listed: its own tranche and the tranche names its
    map gives its peers (`server/coord/netmap.go:247-252,265-273`). Since a relay is in a map only
    when it serves the node's own tranche, a relay with a non-empty `serves` is never shown with
    an empty list. The client rule below gives the same result as with the full list. A client MUST NOT send to
    a peer through a relay whose `serves` is non-empty and does not contain the peer's tranche
    name, when the map gives the peer's tranche (a peer shown without one is governed by the
    bundle's destinations alone) (client rule and the peer-tranche source: `07` §11.4; `client/relaynet/relaynet.go:1237`).
- `tickets` = `SignedTickets` over `Tickets{src_node: self id, src_key: self WG key, dsts: the
  WG keys of exactly the peers in this map (in peer order; includes reply-only peers), issued:
  the map's `issued`, expires: the map's `lease_expires` (= issued + 24 h, `NetMapLeaseValid`)}`,
  with no `relay` field: the bundle "for any relay". `dsts` is `[]` when there are no peers; the
  bundle is present whenever the ticket key exists (even with no relays). A v0.5.12 coordinator
  still sends it in every map, for relays and clients from before v0.5.8.
- `relay_tickets` (**new in v0.5.8**; JSON object, omitted when the map has no relays) = one
  `SignedTickets` per relay in `relays`, keyed by the relay's **name**. Its payload is the same
  `Tickets` with `relay` = that relay's **node id** and `dsts` = the WG keys (in peer order) of
  only those peers whose tranche the relay serves (all peers when the relay's `serves` is empty;
  `[]` when none) (`server/coord/netmap.go:92-119,275-281`, `core/api/api.go:312-319,344-356`).
  A relay shown this bundle learns only the peers it may carry traffic for, and the bundle is
  refused by any other v0.5.8+ relay (§7).
- A client from v0.5.8 MUST register at a relay with `relay_tickets[<relay name>]` when the map
  has one, and with `tickets` otherwise (a coordinator before v0.5.8)
  (`client/relaynet/relaynet.go:243-287`). Clients before v0.5.8 ignore `relay_tickets` and
  `relays[].serves` and register everywhere with `tickets`.
- Clients MUST hand bundles to the relay protocol unchanged (`07` §5.2) and MUST NOT use relays
  or tickets from a quarantined or lease-expired map (`client/daemon/apply.go:247,430-438`).
- The map's `revoked_serials` also lists revoked **relay** certificates; clients refuse a
  relay whose certificate serial is listed (`07` §5.1).
- Signing is deferred until the map is known to be sent, and the map digest that decides
  "unchanged for this node" covers what the tickets will say but not their times (informative;
  `server/coord/netmap.go:73-85`, `server/coord/limits.go:146-171`; `03-node-api.md`). Since
  v0.5.11 the digest also covers the public ticket key the bundles will be signed with
  (`server/coord/netmap.go:244-246`, `server/coord/limits.go:162`), so a rotation (§5) makes
  every node's map new.

The coordinator does not know or filter by relay software version: relays of different
relayproto generations are listed alike, although each can serve only clients of its own
relayproto version (`07` §13), and a relay from before v0.5.8 is listed with per-relay bundles it
does not enforce.

**`serves` enforcement (changed in v0.5.8).** Up to v0.5.7 `serves` was enforced only by leaving
a relay out of other tranches' maps; relays did not know tranches, so a node that learned the
relay's address could register there with its ordinary bundle. Since v0.5.8 it is enforced in
three places: the coordinator's map (above), the relay itself (it is told `serves` as tranche
ids in relay sync, refuses and drops registrations of nodes whose certificate carries another
tranche id, and refuses bundles naming another relay; §7), and the client's choice of relay per
peer. All three need v0.5.8+: with an older relay or an older coordinator the pre-v0.5.8
behaviour remains.

Example `relays` entry:

```json
{"name":"aws","node_id":"q3v7x2k6m4n5p6r7s2t3u2w3xy","identity":"aws.relay.mesh.example.net","priority":10,
 "endpoints":[{"transport":"udp","host":"aws.relay.example.net","port":41900},
              {"transport":"tls","host":"aws.relay.example.net","port":443}],
 "serves":["core","edge"]}
```

Example per-relay ticket payload (the bytes that are signed; `relay` is the relay's node id):

```json
{"src_node":"b2c4d6e2f3g5h7j2k4m6n2p3q5","src_key":"3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","dsts":["kq7Cw0n2s6m1xY8b3V9z0aQ4r5t6u7w8y9A0B1C2D3E="],"issued":"2026-12-04T10:00:00Z","expires":"2026-12-05T10:00:00Z","relay":"q3v7x2k6m4n5p6r7s2t3u2w3xy"}
```

---

## 7. Applying a sync response (relay MUST)

`engine.Apply` (`relay/engine/engine.go:361-451`):

1. If `ticket_key` is exactly 32 bytes and differs from the current key, install it and set
   `ticket_key_since = now`; a key of any other length is ignored (the old one is kept), and
   then `previous_ticket_keys` is ignored too. (v0.5.11) With a 32-byte `ticket_key`, replace
   the accepted previous keys with the 32-byte entries of `previous_ticket_keys` that are not
   the current key (others ignored).
2. Set `enabled`.
3. Replace the denylist with the 32-byte entries (others ignored).
4. Replace the revoked-serial set with `revoked_serials` (lower-cased; an absent field means
   none) (**new in v0.3.x**).
5. Replace the served set with `serves` (tranche ids; an absent or empty field means every
   tranche) (**new in v0.5.8**).
6. **Immediately drop** every registration whose key is now denylisted, whose client
   certificate serial is now revoked, (v0.5.8) whose node certificate carries a tranche id
   that is no longer served, or (v0.5.11) whose bundle verified under a ticket key that is
   neither the current one nor a listed previous one (closing its TLS connection) (tests
   `TestRevokedCertificates`, `relay/engine/serves_test.go`, `relay/engine/hardening_test.go`).
7. Remember `version` as `known_version` for the next request.
8. Report "changed" iff the cached form (`config.json` content without `synced_at`, including
   `revoked_serials`, `serves` and `previous_ticket_keys`) changed.

The cached configuration (`config.json`, §8) is loaded at start, so revocations and the served
set survive a relay restart while the coordinator is unreachable (`relay/engine/engine.go:319`).

Effects of the configuration: `enabled:false` → Data refused with `Denied` (registrations and Echo
still work); no ticket key → registrations refused (`07` §5.3).

Registration checks that come from the coordinator's configuration (**v0.5.8**; frame-level
detail in `07` §5.3 and 07 §5.7;
`relay/engine/engine.go:605-692`). A relay MUST refuse a registration, with the `error` text
shown, when:

- the bundle's signature verifies under neither the current ticket key nor (v0.5.11) a listed
  previous one, or the key it verified under was retired while it was being checked: `bad
  ticket signature`;
- the bundle's payload has a non-empty `relay` that is not the relay's own node id (the node id
  in its own certificate): `tickets are for another relay`. A bundle with no `relay` (the legacy
  `tickets`, or any bundle from a coordinator before v0.5.8) is accepted, unless the relay runs
  with `RELAY_REFUSE_ANY_RELAY_TICKETS=true` (new in v0.5.11, §9): then `tickets name no relay;
  update the client`;
- the served set is non-empty and the tranche id in the registering node's certificate is not in
  it: `this relay doesn't serve the node's tranche`;
- (**new in v0.5.11**) a bundle for the same WireGuard key (`src_key`) with a later `issued` was
  already registered and has not expired: `tickets are older than ones already registered; use
  the newest`. The relay remembers, per key, the newest `issued` it registered until that bundle
  expires (`relay/engine/engine.go:679-690`). A client MUST register its newest bundle and MUST
  NOT go back to an older one (07 §11.2). The relay also answers `Status(Denied)` to a sender
  whose bundle is older than its destination's when the destination's bundle does not list the
  sender (07 §5.7).

**Interop note:** because a v0.5.12 relay by default still accepts the legacy bundle, a node of
a **served** tranche can register with `tickets` and then relay to any of its peers, including
peers in tranches the relay does not serve; the per-relay destination filter binds only clients
that use `relay_tickets`. What v0.5.8 closes on the relay is registration by nodes of tranches it
does not serve and reuse of one relay's bundle at another. v0.5.12 adds the relay setting
`RELAY_REFUSE_ANY_RELAY_TICKETS` to close the rest once no client before v0.5.8 is left; a
v0.5.12 coordinator still sends the legacy bundle in every map (upstream's docs/relay.md plans to
drop it, and make the setting the default, in v0.6).

## 8. Relay state directory

Default `/var/lib/relay` (`relay/state/state.go:29-30`), overridable by `--state` or
`RELAY_STATE`. Directory mode 0700, files 0600, every write atomic: temp file `.<name>.*` in the
directory, fsync, rename, directory fsync (`relay/state/state.go:143-201`). JSON, two-space indented, trailing
newline.

| File | Written by | Content |
|---|---|---|
| `identity.json` | `relay enroll`, certificate renewal | `server` (coordinator URL), `ca_file` (omitempty; used only by `relay enroll` since v0.3.x), `name`, `node_id`, `fqdn`, `identity_key` (base64 PKCS#8 ECDSA P-256), `cert_chain` (array of base64 DER: leaf, intermediate), `root_ca` (base64 DER, pinned at enrollment; since v0.3.x also the only root trusted for the coordinator), `coordinator_key` (base64), `enrolled_at` |
| `usage.json` | `relay serve` (every 5 s if changed, at exit) | `day`, `bytes`, `cap_reached_total` (`07` §9) |
| `config.json` | `relay serve`, after each 200 sync | `ticket_key` (omitempty), `ticket_key_since` (omitzero), `previous_ticket_keys` (omitempty, base64, **new in v0.5.11**), `denylist` (omitempty), `revoked_serials` (omitempty), `serves` (omitempty, tranche ids, **new in v0.5.8**), `enabled`, `synced_at` (omitzero) (`relay/state/state.go:96-109`) |
| `status.json` | `relay serve`, every 5 s and at exit | informative, for `relay status` (below) |

On start, `relay serve` loads `identity.json` (required: "not enrolled: run relay enroll …"),
`usage.json` and `config.json` (both optional) and serves at once on the cached configuration.
A `config.json` written by a relay before v0.5.8 has no `serves` and is read as "every tranche"
until the first sync.

`status.json` (informative; `relay/state/state.go:111-141`): `written`, `version`, `name`, `fqdn`, `udp`,
`tls`, `day`, `relay_egress_bytes_today`, `relay_egress_cap_bytes`, `relay_cap_reached_total`,
`enabled`, `ticket_key_known`, `ticket_key_since`, `denylisted` (count), `serves` (tranche ids,
omitted when empty, new in v0.5.8), `last_sync_attempt`,
`last_sync_ok`, `last_sync_error`, `cert_not_after`, `registrations` (array of `{node_id, key
(base64 WG key), udp, last_seen, expires}`, sorted by node id).

---

## 9. Relay binary: commands, flags, environment, service

`relay <command>` (`relay/cmd/relay/main.go:43-84`); errors print `relay: <err>` and exit 1;
usage errors exit 2.

| Command | Flags (env default) | Notes |
|---|---|---|
| `enroll` | `--server URL` (required), `--name NAME` (required), `--state DIR` (`RELAY_STATE`, else `/var/lib/relay`), `--ca FILE` (extra PEM CA for the control host's TLS cert), `--fingerprint F` (**new in v0.5.7**: enroll only with the coordinator that has this fingerprint) | §2.1 |
| `serve` | `--state DIR` (`RELAY_STATE`), `--udp ADDR` (`RELAY_UDP`, else `:41900`), `--tls ADDR` (`RELAY_TLS`, else `:443`) | env `RELAY_DAILY_CAP` (default `1GB`), `RELAY_NODE_SHARE` (default `25%`; since v0.5.11 the part of the cap the nodes of one **owner** use together; `07` §9), `RELAY_DAY_UTC_OFFSET` (default `+09:00`), `RELAY_REQUIRE_BIND_CHECK` (**new in v0.5.8**, default `false`; any value Go's `strconv.ParseBool` accepts; below), `RELAY_REFUSE_ANY_RELAY_TICKETS` (**new in v0.5.11**, default `false`, same syntax; below); stops on SIGINT/SIGTERM; refuses to start on a bad value (since v0.5.11 also on a cap or share that is NaN or infinite) |
| `status` | `--state DIR`, `--json` | reads `status.json`; "status is stale" if older than 30 s; since v0.5.8 a line `serves:        nodes of N tranches only (<ids>)` when the served set is not empty; ends with Prometheus-style lines `relay_egress_bytes_today N`, `relay_egress_cap_bytes N`, `relay_cap_reached_total N`, `relay_registrations N` |
| `install` | `--bin PATH` (default `/usr/local/bin/relay`), `--state DIR` (default `/var/lib/relay`) | Linux + root only; needs an existing system user `relay`; copies itself to `--bin`, writes `/etc/relay/relay.env` (if absent) and `/etc/systemd/system/relay.service`, chowns the state dir to `relay`, `systemctl daemon-reload` + `enable`; restarts the service if already enrolled |
| `version` / `--version` | | prints `relay <version>` |

An environment variable set to the empty string counts as unset (`envOr`,
`relay/cmd/relay/main.go:86-91`).

`RELAY_REQUIRE_BIND_CHECK` (v0.5.8; `relay/cmd/relay/main.go:217-222`,
`relay/engine/engine.go:128-135`): with `true`, a session whose node did not ask for the
`bind-check` capability at registration (every node before v0.5.8) gets **no UDP binding** and is
served on its TLS stream only; with the default `false` such a session binds the source address
its Bind arrives from, as before v0.5.8. It is meant to be turned on once no node older than
v0.5.8 uses the relay. The capability and its frames are in `07` §6.5.

`RELAY_REFUSE_ANY_RELAY_TICKETS` (v0.5.11; `relay/cmd/relay/main.go:223-228`,
`relay/engine/engine.go:136-140,637-638`): with `true`, registrations whose bundle names no relay
(the legacy `tickets` bundle, or any bundle from a coordinator before v0.5.8) are refused with
`tickets name no relay; update the client` (§7). Clients from v0.5.8 register with
`relay_tickets` and are unaffected; clients before v0.5.8, and every client of a coordinator
before v0.5.8, lose this relay. Not written into the env file `relay install` creates.

`serve` runtime duties (`relay/cmd/relay/main.go:196-438`):
- UDP and TCP listeners; a listener failure stops the process.
- Maintenance every 5 s (sweep expired registrations, flush usage), status file every 5 s.
- Coordinator sync loop (§4.6).
- **Certificate renewal:** checked at start and hourly; renews via `POST /api/v1/node/renew` with
  the same identity key when fewer than **3 days** remain (node certificates live 7 days), and on
  a 409 from relay sync. The new chain is saved to `identity.json` (FQDN updated from the leaf's
  first DNS SAN) and used for new TLS handshakes on the relay listener; the coordinator client
  is replaced so its next request opens a new connection with the new chain (v0.5.7, §4.6)
  (`relay/cmd/relay/main.go:301-331,383-401`).

Systemd unit (informative; `relay/cmd/relay/install.go:21-79`): `After=` and `Wants=`
`network-online.target time-sync.target` (`time-sync.target` new in v0.5.11), `User=relay`, `EnvironmentFile=-/etc/relay/relay.env`,
`Environment=RELAY_STATE=<dir>`, `ExecStart=<bin> serve`, `Restart=always`, `RestartSec=2`,
`AmbientCapabilities=CAP_NET_BIND_SERVICE` (TLS on 443), `ProtectSystem=strict`,
`ReadWritePaths=<dir>`, plus standard hardening. The env file written by `install` when none
exists (`relay/cmd/relay/install.go:82-94`; it does not set `RELAY_NODE_SHARE`, so the 25 %
default applies; the commented `RELAY_REQUIRE_BIND_CHECK` lines are new in v0.5.8), other
comment lines left out here:

```
RELAY_DAILY_CAP=1GB
RELAY_DAY_UTC_OFFSET=+09:00
RELAY_UDP=:41900
RELAY_TLS=:443
# Once no node older than v0.5.8 is left: deliver over UDP only to
# addresses a node has confirmed it receives at (older nodes can't, and
# would be served over their TLS connection only).
#RELAY_REQUIRE_BIND_CHECK=true
```

Deployment (informative; `deploy/aws/relay.yaml`): the host firewall must admit UDP on the relay
UDP port (default 41900) and TCP on the TLS port (default 443) from anywhere. Since v0.5.8 the
template turns on termination protection and adds alarms for charged surplus CPU credits and for
outbound bytes per hour (default 2 GB, twice the default daily cap in one hour; the relay's cap
counts relayed packets only, not what the relay answers itself). The container image
(`deploy/relay-container/Dockerfile`) takes the same environment variables.

---

## 10. Compatibility

- Coordinator migration: a v0.5.12 coordinator started on a store created by v0.1.x creates the
  relay tranche, its intermediate and the ticket key on start (idempotent,
  `server/cmd/hyperspace/main.go:308-312`; test `TestRelayMigration`). Tranche rows written before milestone 8 may carry an obsolete
  `may_relay_for` field; it is ignored on load and dropped on the next write
  (`core/model/model.go:283-285`).
- v0.1.x clients ignore `relays`/`tickets` in maps; relays never see them. A v0.1.x coordinator
  has no relay sync endpoint (a v0.5.12 relay pointed at it fails the pinned TLS handshake anyway,
  §4.6, and never learns a ticket key, so it refuses all registrations).
- v0.2.x coordinator ↔ v0.5.12 relay, v0.5.12 coordinator ↔ v0.2.x relay: §4.6 interop note. The
  relay sync request is unchanged since v0.2.x; the response gained `revoked_serials` (v0.3.x),
  `serves` (v0.5.8) and `previous_ticket_keys` (v0.5.11), and its `version` became a digest
  (v0.5.8).
- v0.5.11 ↔ older (relay, coordinator): `previous_ticket_keys` is ignored by older relays (a
  rotation then refuses old-key bundles at once, §5); a v0.5.12 relay with an older coordinator
  never sees a rotation. The scoped denylist needs a relay that enforces `serves` (§4.3). The
  `tranche_id` of tombstones is unknown to older coordinators.
- v0.5.0–v0.5.7 ↔ v0.5.8+ (relay, coordinator, client in any combination): every v0.5.8 addition
  in this chapter is an optional field that the older side ignores (`serves` in relay sync and
  in map relays, `relay_tickets`, the `relay` field of a ticket payload); §4.6 and §6.2 say what
  protection is missing in each combination.
- Store: the `tombstone` table is new in v0.5.8 and unknown to older coordinators; whether an
  older coordinator can still open the store is a store-rollback question, covered in
  `13-coordinator-internals.md`.
- v0.2.x relays and v0.3.x relays can be listed in the same maps but each serves only clients of
  its own relayproto version (`07` §13); the coordinator cannot tell them apart.

---

## 11. Interop notes and docs/code differences (summary)

- **Interop note:** relay nodes' keys expire 90 days after enrollment; since v0.5.8 they are
  extended with `hyperspace node reauthorize`, before that there was no extension path (§2.2).
- **Interop note:** on coordinators up to v0.5.7 every relay usage persist bumps every node's
  map; v0.5.8 and later do not (§4.5).
- **Interop note:** disabling a relay's node (vs. its relay record) doesn't stop forwarding on the
  cached configuration (§4.6), although its certificate serial is then in every node's
  `revoked_serials`, so clients stop connecting to it.
- **Interop note:** `relay list` shows cap 0 as `unlimited` (§3.3).
- **Fixed in v0.5.7:** after a certificate renewal the relay opens a new coordinator connection
  (§4.6). v0.5.0–v0.5.6 relays keep the pooled connection and lose the coordinator (at once
  against a coordinator up to v0.5.7; when the old certificate expires against v0.5.8+).
- **Interop note:** a v0.3.x or later relay cannot reach a v0.2.x coordinator (pinned mesh TLS,
  §4.6), and a v0.5.8+ relay needs TLS 1.3 from the coordinator; upgrade the coordinator first.
- **Interop note:** relay sync `version` is an opaque 64-bit digest since v0.5.8, not a growing
  counter (§4.4).
- **Interop note:** the legacy `tickets` bundle is still sent and, unless
  `RELAY_REFUSE_ANY_RELAY_TICKETS` is set (v0.5.11), still accepted by every relay, so the
  per-relay destination filter binds only clients that use `relay_tickets` (§7).
- **Interop note (v0.5.11):** a ticket-key rotation is seen as an overlap only by v0.5.12 relays;
  older relays refuse old-key bundles at once (§5). A scoped denylist is safe only with relays
  that enforce `serves` (§4.3).
- docs/relay.md vs v0.5.12: the doc's "v0.5.11 additions" say the relay sync configuration is
  computed once per view, the denylist and revoked serials are scoped, and one poll waits per
  relay, all as the code does (§4.2, §4.4, §6.1). Also: sync pacing (§4.6); usage flush 5 s (doc: "at least every 10 s");
  `relay install` also accepts `--state` and `relay enroll` `--fingerprint` (neither in the
  doc's command list); the doc's main text still says the relay sync `Version` "grows whenever
  ticket key, denylist or enabled change", while its "v0.5.8 additions" section and the code make
  it a digest that also covers `revoked_serials` and `serves` (§4.4); the doc says the denylist
  holds deleted nodes' keys "for 24 hours", which in the code is the map lease
  (`api.NetMapLeaseValid`, 24 h).

## 12. Open questions

- Ticket key rotation is by hand only; v0.5.12 has no schedule for it, and the end of an overlap
  does not wake waiting relay syncs (§4.4, §5).
- `revoked_serials` drops a registration only if the relay's **current** registration for that
  WireGuard key was made with the revoked certificate; tickets (signed per map, 24 h) are not
  tied to a certificate serial, so a node can re-register with a new, valid certificate and the
  same tickets. This is consistent (the node is then active again), but it means the serial list
  is not a substitute for the denylist.
- The version values need not be reproducible across implementations; only the rules of §4.4
  are normative.
- Whether a pre-v0.5.7 relay ends up locked out against a v0.5.8+ coordinator exactly as §4.6
  derives has not been run; the derivation is from the coordinator's certificate-standing rules.
