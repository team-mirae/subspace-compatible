<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 13. Coordinator internals

Release: **v0.5.12** (source commit c0f35a3). Paths in citations are relative to the
source root. Copyright (c) 2026, Mirae Research.

This document describes what a from-scratch coordinator (`hyperspace` replacement) must
reproduce *behind* its network interfaces: the data model and its rules, store semantics that
show up externally (including the audit/SSH-log journal), initialization and migrations, host
settings, the admin command surface, TLS/ACME and mesh-TLS serving, key encryption at rest,
in-memory limits, background jobs and address allocation. The wire
protocols are in 02–11; the PKI profiles in 01; policy and network maps in 04.

## 13.0 Normative scope

| Label | Meaning |
|---|---|
| **Normative** | A coordinator MUST behave this way for v0.5.12 clients, relays and zeropoint to work and for the mesh to keep its security properties (e.g. validation rules, tranche ceilings, relay tranche shape, key lifetimes nodes rely on). |
| **Normative (data-compat)** | Required only for a coordinator that must open an existing v0.2.x–v0.5.12 store directory or restore a v0.2.x–v0.5.12 backup (same root CA and coordinator identity, so nodes need not re-enroll). |
| **Informative** | How v0.5.12 is built; a replacement MAY differ. |

A coordinator that is initialized fresh does not need the store or backup formats, but it
does need every validation and cross-row rule in §13.2, because clients and relays assume
them (e.g. relays never appear as peers; node names are unique mesh-wide; a node's keys never
change).

---

## 13.1 Deployment configuration (normative)

Source: `core/validate/validate.go`, `server/db/db.go:256-312`.

The deployment variables are stored in one row (table `config`, id `deployment`):

| JSON name | Type | Meaning |
|---|---|---|
| `id` | string | Always `"deployment"`. |
| `control_host` | string | Public host name of the control server. |
| `webauthn_rp_id` | string | WebAuthn RP ID. |
| `mesh_domain` | string | Mesh DNS suffix. |
| `mesh_cidr` | array of prefix strings | Exactly one IPv4 prefix and at most one IPv6 prefix. |
| `gate_domain` | string | Public zone for zeropoint routes. |
| `relay_domain` | string, omitempty | Zone for relay endpoint names; optional. |

(`ConfigRow` embeds `validate.Deployment`, so its fields are flattened into the row.)

`Deployment.Check` (there is no override; failures are reported together, except that if any
rule-1 domain check fails only those errors are reported, and `mesh_cidr` reports only its first
problem; `core/validate/validate.go:128-178,202-229`):

1. `control_host`, `webauthn_rp_id`, `mesh_domain`, `gate_domain` each pass `Domain` (§13.2.1).
2. `control_host` is within `webauthn_rp_id` (equal or a subdomain).
3. Neither `control_host` nor `webauthn_rp_id` is within `mesh_domain` or `gate_domain`.
4. Neither `mesh_domain` nor `gate_domain` is within `webauthn_rp_id`.
5. `gate_domain` and `mesh_domain` are not within each other.
6. `mesh_cidr`: every prefix canonical (masked), private (RFC 1918 or ULA, Go
   `Addr.IsPrivate`), not overlapping `100.64.0.0/10`, not overlapping each other; exactly one
   IPv4 prefix and at most one IPv6 prefix.
7. If `relay_domain` is set: it passes `Domain`; it and `mesh_domain`, and it and
   `gate_domain`, are not within each other; `control_host` is not within it.

"Within" is case-insensitive: `name == domain` or `name` ends with `"." + domain`.

Immutability (`server/db/db.go:299-311`): once written, every field except `relay_domain` is fixed.
`hyperspace config set relay_domain` is the only change path (§13.6.10).

> Note: docs/spec.md §0 describes `config set` for the other variables and a dual-RP-ID window.
> v0.5.12 refuses any change except `relay_domain`.

---

## 13.2 Data model (normative)

Source: `core/model/model.go`, `server/db/db.go`, `server/ca/ca.go:73-83`,
`server/store/schema.go:464-491`.

All rows are stored as Go `encoding/json` of the types below; unknown fields in stored rows
are ignored on load (`json.Unmarshal`). Times are `time.Time` (RFC 3339 with nanoseconds,
UTC as written by the store clock). `[]byte` is standard base64. `netip.Prefix`/`netip.Addr`
are text forms; an `omitzero` address or prefix is omitted when invalid/zero.

### 13.2.1 Identifiers and name rules

- **Row ids** (`db.NewID`, `server/db/db.go:276-283`): 16 random bytes, base32 standard alphabet, no
  padding, lowercased: 26 characters `[a-z2-7]`. Fixed ids: `deployment` (config), `host`
  (hoststate), `policy` (policy). Relay and relay-usage rows use the node id. Registration links
  use the hex SHA-256 of their token. Audit rows use the sequence number formatted `%020d`;
  SSH-log rows a random request id.
  Store ids must be non-empty and contain no `NUL` or `/` (`Put`, `server/store/schema.go`).
- **Label** (`validate.Label`): 1–63 bytes of `a-z`, `0-9`, `-`, no leading or trailing `-`,
  and not reserved. Used for node, tranche, route host and group names (and relay names in
  `relay enroll`).
- **Reserved labels**: `www`, `api`, `relay`, `_acme-challenge`, `_zp`, `hyperspace`,
  `subspace`, `zeropoint`, `localhost` (case-insensitive). Only the built-in relay tranche may
  be named `relay` (its validation skips `Label`).
- **Node names (v0.5.11)** (`validate.NodeName`): a new node name is a Label that is not one of
  `wpad`, `isatap`, `autodiscover`, `autoconfig`, `local`, `localdomain`, `broadcasthost`,
  `ip6-localhost`, `ip6-loopback`, `ip6-localnet`, `ip6-allnodes`, `ip6-allrouters`, and not a
  tranche's name (§13.2.8); a new tranche's name is not a node's (§13.2.7).
- **Domain** (`validate.Domain`): 1–253 characters, at least two labels separated by `.`, each
  label either a valid Label or a reserved one. No trailing dot.
- **Username** (`core/model/model.go:78-92`): 1–32 bytes, first `a-z`, rest `a-z0-9-._`. Usernames are also
  SSH principals.

### 13.2.2 Tables

| Table | Row type | Id | Unique keys | Foreign keys (all ON DELETE RESTRICT) | Notes |
|---|---|---|---|---|---|
| `config` | ConfigRow | `deployment` | | | §13.1 |
| `hoststate` | HostStateRow | `host` | | | §13.11 |
| `tranche` | Tranche | NewID | `name` | | |
| `user` | User | NewID | `username` | `enroll_tranches` → tranche | |
| `credential` | Credential | NewID | `rp_id + " " + base64url-raw(credential_id)` | `user_id` → user | unwatched (v0.5.8) |
| `session` | Session | hex SHA-256 of the session token | | `user_id` → user, `credential_id` → credential | unwatched (v0.5.8) |
| `group` | Group | NewID | `name` | `members` → user | |
| `node` | Node | NewID | `name`, `mesh_ip4` (when valid), `mesh_ip6` (when valid), `wg_pubkey` | `owner_user_id` → user, `tranche_id` → tranche | |
| `pinhole` | Pinhole | NewID | | from_node, from_tranche, to_node, created_by | |
| `route` | Route | NewID | `host` | gate_node, gate_tranche, target_node, created_by, allowed_users, allowed_groups | |
| `reglink` | RegistrationLink | hex SHA-256 of token | | `user_id` → user | audit redacted; unwatched (v0.5.8) |
| `key` | ca.Key | NewID | | `tranche_id` → tranche | immutable; audit redacted |
| `policy` | PolicyRow | `policy` | | every user/group/node/tranche id the rules name | |
| `sshlog` | SSHLogRow | request id | | none | **journal table** (§13.3.3): append-only, not in memory or snapshots |
| `relay` | Relay | node id | | `node_id` → node, `serves` → tranche | |
| `relayusage` | RelayUsageRow | node id | | none | unwatched (v0.5.8) |
| `retiredcerts` | RetiredCertRow | certificate serial (hex) | | none | new in v0.4.0 (§13.2.15) |
| `tombstone` | TombstoneRow | node id | | none | new in v0.5.8 (§13.2.18) |
| `renewal` | RenewalRow | node id | | none | new in v0.5.8 (§13.2.19); unwatched; audit redacted |
| `restore` | RestoreRow | `restore` | | none | new in v0.5.8 (§13.2.20); unwatched |
| `dnsrecord` | model.DNSRecord | lowercase FQDN | | `nodes` → node, `tranches` → tranche | new in v0.5.0 (§13.2.16) |
| `dnssettings` | DNSSettingsRow | `dns` | | none | new in v0.5.0 (§13.2.17) |
| `audit` | AuditEntry | `%020d` seq | | | **journal table**, written only by the store |

v0.4.0 added `retiredcerts` to the v0.2.x/v0.3.x set, v0.5.0 added `dnsrecord` and
`dnssettings`, and v0.5.8 adds `tombstone`, `renewal` and `restore`. New fields since v0.2.x:
`tranche.last_ip4`, `node.node_cert_not_after`, `node.service_certs`, `node.revoked_certs`;
since v0.5.0: `node.node_certs`, `node.prev_cert_serial`, `node.prev_cert_not_after`,
`node.prev_cert_until`, `route.cross_origin`, `route.compress` (all v0.5.8) and
`sshlog.touch_window` (v0.5.9) (below). Journal tables can have no unique keys, foreign keys or
row checks (`server/store/schema.go:116-120`).

**Unwatched tables (v0.5.8; `server/store/schema.go:67-76`, `server/db/db.go:342-350`).** A
commit that changes only unwatched tables (and journal tables) advances the store sequence but
not the *watch* sequence, so it wakes no long-poll and changes no map version (§13.3.1). The
unwatched tables are exactly those that feed no network map, relay configuration or gate
configuration: `credential`, `session`, `reglink`, `relayusage`, `renewal`, `restore`.

### 13.2.3 `user`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `username` | string | Username rule; unique; **immutable**. |
| `display_name` | string, omitempty | |
| `status` | `active` \| `suspended` | |
| `roles` | array of `admin` \| `member` | Non-empty. Host-created users get exactly `["admin"]` or `["member"]`. |
| `enroll_tranches` | array of tranche ids, omitempty | Tranches the user may enroll nodes into; no duplicates or empty ids. |
| `created_at` | time | |

Cross-row (`checkUser`, `server/db/db.go:715-736`): the service user `svc-relay` must have roles exactly
`["member"]`; a tranche in `enroll_tranches` must be the relay tranche if and only if the user is
`svc-relay`.

Transitions: `active` ⇄ `suspended` (host `user suspend`/`user resume`). There is no delete.
A suspended user's nodes are inactive (§13.2.8), and the user cannot get a registration link.
Since v0.5.8, suspending a user deletes the user's sessions and marks the user's unused
registration links used, in the same commit, so resuming revives neither
(`server/hostctl/commands.go:865-871`, `server/auth/auth.go:188-212`).

One user owns at most **100** nodes (`model.MaxNodesPerUser`, `core/model/model.go:333`;
v0.5.8): the store refuses a node insert or a change of owner that would leave the new owner
with more (`user "<u>" already owns 100 nodes, the most one user may; delete one first`,
`server/db/db.go:876-884`). Relays count against `svc-relay` the same way.

`svc-relay` (`db.RelayServiceUser`): created on demand when an admin approves the first relay
enrollment (`server/coord/relay.go:141-159`), with display name `relay service user (no sign-in)`,
`["member"]`, `enroll_tranches` = [relay tranche]. It can never hold credentials or
registration links (`server/db/db.go:360-363,454-457`).

### 13.2.4 `credential`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `user_id` | string | Required. |
| `rp_id` | string | A Domain, or exactly `localhost` (dev mode). |
| `credential_id` | bytes | 1–1023 bytes. |
| `cose_alg` | int | `-7` (ES256) or `-8` (EdDSA); no PQ algorithm is accepted in v0.5.12 (`IsPQAlg` is always false). |
| `public_key` | bytes | COSE_Key, non-empty. |
| `aaguid` | bytes, omitempty | Empty or 16 bytes. |
| `sign_count` | uint32 | |
| `nickname` | string, omitempty | ≤ 64 runes, no control characters, U+2028/U+2029 (`CleanNickname`). |
| `status` | `active` \| `retired` \| `removed` | |
| `position` | int, omitempty | ≥ 0; display order. |
| `flagged` | string, omitempty | Reason a credential is suspect (set when the signature counter fails to increase); a flagged credential can't sign in. |
| `created_at` | time | |
| `last_used_at` | time, omitzero | |

Cross-row: `user_id`, `rp_id`, `credential_id`, `cose_alg`, `public_key` are immutable;
`removed` is final. Display label: nickname, else `key-` + first 6 characters of the id.

Transitions: `active` → `removed` (owner removes the key on the web page, 02; its sessions are
deleted in the same commit). `retired` exists in the schema but v0.5.12 never sets it: the
classical-auth sunset is enforced at sign-in time instead (§13.11). There is no command to clear
`flagged` in v0.5.12.

### 13.2.5 `session`

| Field | Type | Rules |
|---|---|---|
| `id` | string | Hex SHA-256 of the cookie token (the token itself is never stored). |
| `user_id`, `credential_id` | string | The credential must belong to the user. |
| `auth_class` | `classical` \| `pq` | Must equal the credential's class. |
| `issued_at`, `expires_at` | time | `expires_at` > `issued_at`. Lifetime 12 h, cut to the classical-auth cutoff for classical sessions (`server/auth/auth.go:551-556`). |

Sessions are deleted on logout, on key removal and (v0.5.8) when their user is suspended.
Since v0.5.8 a maintenance job deletes sessions past `expires_at`, and classical sessions once
the classical-auth cutoff has passed (§13.9); until it runs they are rejected when used.

### 13.2.6 `group`

`id`, `name` (Label, unique), `members` (user ids, no duplicates). v0.5.12 has no command that
creates or edits groups; groups can only exist in a store written by other tooling.

### 13.2.7 `tranche`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `name` | string | Label (relay tranche: exactly `relay`); unique; immutable. From v0.5.11 a new tranche can't take a node's name (`a node is named "<n>"; a tranche can't take a node's name`, `server/db/db.go:802-809`). |
| `level` | int | 0–1000; 0 = most trusted; immutable. |
| `exposed` | bool | Forced true for gate tranches at creation. |
| `routable` | bool | Never true at level 0. |
| `gate` | bool, omitempty | Gate ⇒ exposed and not routable; immutable. |
| `relay` | bool, omitempty | The built-in relay tranche; immutable. |
| `description` | string, omitempty | |
| `subnet4` | prefix (always serialized; `""` when invalid) | Non-relay: canonical IPv4 prefix inside `mesh_cidr`, not overlapping another tranche's. Relay: must be invalid (empty). Immutable. |
| `subnet6` | prefix, omitzero | Optional canonical IPv6 prefix inside `mesh_cidr`, non-overlapping. Immutable. v0.5.12 never sets it. |
| `created_at` | time | |
| `last_ip4` | addr, omitzero | **New in v0.3.x.** The address handed out last in this tranche: the allocation cursor of §13.10. Written by the coordinator in the same commit as an enrollment or demotion that allocates an address (so `node.enroll` and `node.demote` audit rows also list a `tranche` change). Absent on older rows and on the relay tranche. Not validated. |

Relay tranche shape (`core/model/model.go:289-300`): name `relay`, `exposed:true`, `routable:false`,
`gate:false`, no subnets; created with level 1000 (`coord.RelayTrancheLevel`) and description
`built-in: relays (docs/relay.md)`. One per mesh (enforced by the unique name).

Obsolete field: rows written before relays existed may carry `may_relay_for`; it is ignored on
load and dropped on the next write (`core/model/model.go:283-285`).

There is no tranche delete or edit command in v0.5.12; only `last_ip4` ever changes.

### 13.2.8 `node`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `owner_user_id` | string | Required. |
| `tranche_id` | string | Required. |
| `name` | string | Label; unique mesh-wide. |
| `mesh_ip4` | addr, omitzero | Non-relay: a host address inside the tranche's `subnet4`, not the network address; unique. Relay: absent. |
| `mesh_ip6` | addr, omitzero | Optional, inside `subnet6`; unique. Never assigned in v0.5.12. |
| `os`, `arch`, `client_version` | string, omitempty | As reported at enrollment (not updated afterwards; live values are kept in memory). |
| `datapath` | `""` \| `kernel` \| `userspace`, omitempty | Relays (which report `relay`) are stored with `""`. |
| `wg_pubkey` | bytes | Exactly 32 bytes; unique; immutable. |
| `mlkem_static_pubkey` | bytes | Exactly 1184 bytes (ML-KEM-768); immutable. |
| `node_cert_serial` | string, omitempty | Lowercase hex (`big.Int.Text(16)`) serial of the last issued node certificate. |
| `node_cert_not_after` | time, omitzero | **New in v0.3.x.** NotAfter of that certificate (written at enrollment and renewal; absent on rows last written by v0.2.x). |
| `prev_cert_serial` | string, omitempty | **New in v0.5.8.** Serial of the certificate the last renewal was asked with (normally the one `node_cert_serial` replaced). |
| `prev_cert_not_after` | time, omitzero | **New in v0.5.8.** NotAfter of that certificate. |
| `prev_cert_until` | time, omitzero | **New in v0.5.8.** Until this instant the previous certificate authenticates the node on every call like the current one; afterwards it is good for renewing only (03 §7). Set at renewal to the previous certificate's NotAfter (zero if that certificate named another owner, tranche or name, was retired or had expired), and cut to now + 1 min when the node is first seen using the new certificate (commit `node.renew.used`). |
| `node_certs` | array of IssuedCert, omitempty | **New in v0.5.8.** Every unexpired node certificate issued to the node, the current one included (written at enrollment and at each renewal), so that all of them are revoked with the node. A renewal is refused while 12 are on record. |
| `service_certs` | array of IssuedCert, omitempty | **New in v0.3.x.** Unexpired service certificates issued to the node (03 §8), at most 64 after pruning. |
| `revoked_certs` | array of IssuedCert, omitempty | **New in v0.3.x.** Certificates of this node retired before expiry: every unexpired node certificate on record and its service certificates at the time of a `node transfer`, a `node demote`, a `node rename` (v0.5.8) or a renewal into another owner, tranche or name (03 §7). |
| `restrict_scope` | string, omitempty | **In force since v0.5.8** (stored but ignored up to v0.5.7). Comma-separated policy targets by id — `self`, `user:<id>`, `group:<id>`, `node:<id>`, `tranche:<id>`; entries are trimmed; anything else (including `*`) is refused. The node may open connections only to nodes one of the targets matches (04). Only the empty string is "no restriction". Set with `node restrict` (§13.6.4). |
| `key_expires_at` | time | Required. Enrollment time + 90 days (exposed tranche) or + 180 days (`KeyLifetime`, `server/coord/netmap.go:469-476`). Since v0.5.8 `node reauthorize` moves it (§13.6.4); nothing else does. |
| `last_seen` | time, omitzero | Not written by v0.5.12 (last-seen is kept in memory). |
| `status` | `active` \| `disabled` \| `quarantined` | |
| `created_at` | time | |
| `enroll_credential_id` | string, omitempty | Key that approved enrollment; immutable once set. Plain id, not a foreign key. |
| `last_credential_id`, `last_credential_at` | string / time, omitempty / omitzero | Latest key approval (enrollment, touch-approved SSH). |

`IssuedCert` (`core/model/model.go:393-397`): `{"serial": <lowercase hex, as in
revoked_serials>, "not_after": <time>}`. Entries of `node_certs`, `service_certs` and
`revoked_certs` whose `not_after` has passed are dropped (`PruneCerts`,
`core/model/model.go:404-422`) whenever the coordinator next writes the node for a renewal, a
service certificate, a rename, a transfer or a demotion; until then they stay in the row but are
no longer listed as revoked. `PruneCerts` also clears the three `prev_cert_*` fields once
`prev_cert_not_after` + 30 days (`model.RenewGrace`, `core/model/model.go:399-402`) has passed.

The node's **live certificates** (`LiveCerts`, `core/model/model.go:425-450`; v0.5.8) are the
unexpired ones among: `node_cert_serial` (`not_after` from `node_cert_not_after`, else a supplied
fallback: the presented leaf's NotAfter on renewal, now + 7 days elsewhere), `prev_cert_serial`,
every `node_certs` entry and every `service_certs` entry; duplicates by serial removed. Retiring
(`RetireCerts`, `core/model/model.go:452-465`) appends every live certificate not already listed
to `revoked_certs` and empties `service_certs`. (Up to v0.5.7 only the *current* node certificate
and the service certificates were retired or listed; superseded node certificates that had not
expired stayed usable.) No check validates these fields.

These fields feed the revocation list sent in maps, gate configs and relay syncs
(`revokedSerials`, `server/coord/netmap.go:489-523`). A coordinator MUST list: for every node
that is **not active**, all of its live certificates (v0.5.8; before: its `node_cert_serial` and
unexpired `service_certs`); for every node, its unexpired `revoked_certs`; and (since v0.4.0)
every unexpired row of `retiredcerts` (§13.2.15); sorted, duplicates removed. (v0.2.x listed
only inactive nodes' current `node_cert_serial`.)

Cross-row (`checkNode`, `server/db/db.go:830-924`):
- (v0.5.11) A **new name** (insert, or `node rename`) must pass `validate.NodeName`: not one of
  `wpad`, `isatap`, `autodiscover`, `autoconfig`, `local`, `localdomain`, `broadcasthost`,
  `ip6-localhost`, `ip6-loopback`, `ip6-localnet`, `ip6-allnodes`, `ip6-allrouters`
  (`core/validate/validate.go:23-43`), and must not be any tranche's name (`node name "<n>" is
  a tranche's name`; `server/db/db.go:835-844`). Nodes that already hold such a name keep it.
  Enrollment checks the reserved names at start and the tranche names at approval itself
  (02 §3.4, §5.3), and also refuses a WireGuard or ML-KEM key another node holds; the store
  holds only `wg_pubkey` unique.
- Relay-tranche nodes have no mesh address; other nodes need a valid one as above.
- A node is in the relay tranche if and only if its owner is `svc-relay`.
- When the owner changes (or on insert), the owner's `enroll_tranches` must contain the node's
  tranche. (So `node transfer` requires the new owner to be allowed in that tranche.) The new
  owner must then own at most 100 nodes (§13.2.3; v0.5.8).
- Keys (`wg_pubkey`, `mlkem_static_pubkey`) never change; new keys mean a new node.
- Tranche change is allowed only toward a strictly higher level (less trusted), never into or
  out of the relay tranche, never into a gate tranche, and (v0.5.8) never **out of** a gate
  tranche (`nodes can't be moved out of a gate tranche; delete the node and enroll it fresh`).
- (v0.5.8) A node that is some route's target can't be moved to a tranche routes may not
  target (not routable, level 0, gate or relay): `route "<host>" publishes "<node>", and tranche
  "<t>" is not routable: delete the route first`.

**Active** (`core/policy/policy.go:144-156`): `status == active` AND now < `key_expires_at` AND
the owner exists and is `active`. Only active nodes appear in network maps, get certificates
renewed, and may call the relay and gate APIs (04).

Transitions: `active` ⇄ `quarantined` (`node quarantine` / `node release`), `active` ⇄
`disabled` (`node disable` / `node enable`); any status can be set from any other by these
commands. `node delete` removes the row (blocked while a pinhole, route, DNS record or policy
rule refers to it); since v0.4.0 its unexpired certificates move to `retiredcerts` and stay on
the revocation list until they expire (§13.2.15), and since v0.5.8 its WireGuard key is kept in
`tombstone` for 24 h (§13.2.18).

### 13.2.9 `pinhole`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `from_node_id` / `from_tranche_id` | string, omitempty | Exactly one set. |
| `to_node_id` | string | Required. |
| `ports` | array of PortRange | Non-empty; each `{proto: tcp\|udp, from ≥ 1, to ≥ from}`. |
| `reason` | string | ≥ 3 bytes. |
| `created_by` | user id | Required. |
| `created_at` | time | |
| `renewed_at` | time, omitzero | |
| `expires_at` | time | 0 < `expires_at − max(created_at, renewed_at)` ≤ 90 days; must be in the future when set or changed. |

Cross-row (`checkPinhole`, `server/db/db.go:929-965`): neither end in the relay tranche; source not in a
gate tranche; source tranche level must be **greater** than the destination's (a pinhole is only
for opening "uphill"; downhill is already allowed). Expired pinholes stay in the store and are
ignored by policy evaluation (04). Since v0.5.6 the coordinator sends new maps at the instant
a pinhole expires (§13.9).

### 13.2.10 `route`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `host` | string | Label (under `gate_domain`); unique. |
| `gate_node_id` / `gate_tranche_id` | string, omitempty | Exactly one; must be a node in a gate tranche / a gate tranche. |
| `target_node_id` | string | Its tranche must be routable, level > 0, not gate. |
| `target_port` | uint16 | ≠ 0. |
| `upstream_scheme` | `http` \| `https` | |
| `access` | `public` \| `user` \| `mesh` | `public`: no users or groups; `user`/`mesh`: at least one. |
| `allowed_users`, `allowed_groups` | arrays of ids, omitempty | No duplicate users. |
| `paths` | array of string | Non-empty; each starts with `/`. |
| `methods` | array, omitempty | **Checked since v0.5.8** on active routes: each is one of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, compared case-insensitively (`route add`/`route edit` store them upper-cased). |
| `body_limit` | int64, omitempty | ≥ 0. |
| `rate` | string, omitempty | **Checked since v0.5.8** on active routes: empty (zeropoint's default) or `N/s`, `N/m`, `N/h` with N a plain decimal number > 0 (digits and at most one point; no sign, exponent, `Inf` or `NaN`). |
| `jail` | string, omitempty | **Checked since v0.5.8** on active routes: empty or `N/D`, N a whole number > 0 (digits only), D a Go duration > 0 (e.g. `20/10m`, `5/24h`). |
| `geo` | string, omitempty | Not validated by the coordinator; passed to zeropoint (11). |
| `deny_anonymizers` | bool, omitempty | |
| `cross_origin` | bool, omitempty | **New in v0.5.8.** Lets other sites' pages send state-changing requests and WebSocket upgrades to a `user` or `mesh` route (11). |
| `compress` | bool, omitempty | **New in v0.5.8.** zeropoint gzips compressible responses (11). Refused unless `access` is `public`. |
| `review_at` | time | 0 < `review_at − max(created_at, renewed_at)` ≤ 180 days; must be in the future when an active route's review date or status changes. |
| `created_by` | user id | |
| `created_at`, `renewed_at` (omitzero) | time | |
| `status` | `active` \| `disabled` | |

The `rate`, `jail` and `methods` checks (`Route.CheckRules`, `core/model/model.go:699-763`) are
part of row validation only while `status == active`, so a route stored by an older version with
a rule that doesn't parse can still be disabled, and must be corrected (`route edit`) before it
can be enabled or otherwise rewritten.

A route is served only while `status == active`, now < `review_at`, its rules pass `CheckRules`
(v0.5.8: a stored route whose rate, jail or methods don't parse is **left out of the gate
configuration**, and `status` and `route list` say so) and the target node is active
(`server/coord/gate.go:149-166`). The gate configuration carries `compress` only for `public`
routes, whatever the row says (`server/coord/gate.go:171-173`). Since v0.5.8 a route also counts
as a grant only from a node in a gate tranche (04).

### 13.2.11 `relay` and `relayusage`

Relay (id = node id):

| Field | Type | Rules |
|---|---|---|
| `node_id` | string | A node in the relay tranche. |
| `priority` | uint32 | Lower is tried first. |
| `endpoints` | array of `{transport: udp\|tls, host, port}` | Always serialized (`null` when none). Each host is an IP literal or a name strictly under `relay_domain` (`validate.RelayHost`); port ≠ 0. An active relay needs at least one. |
| `serves` | array of tranche ids, omitempty | Empty = all tranches. Never the relay tranche. No duplicates. |
| `status` | `active` \| `disabled` | |
| `created_at` | time | |

Created `disabled` with no endpoints when an admin approves a relay enrollment
(`server/coord/enroll.go:514-517`). Becomes `active` automatically when one `relay set` call gives it
both `--priority` and endpoints while it is still in that fresh state (disabled, no endpoints);
endpoints set without `--priority` end the fresh state and leave it disabled
(`server/hostctl/relay.go:232-257`). Later `relay disable` /
`relay enable` toggle it (enable needs endpoints).

RelayUsageRow (id = node id): `node_id`, `report` (the relay's last `RelaySyncRequest`, 08),
`at` (time). No foreign keys. Unwatched since v0.5.8 (§13.2.2).

### 13.2.12 `reglink`

`id` (hex SHA-256 of the token), `user_id`, `created_at`, `expires_at` (must be after
`created_at`), `used_at` (omitzero). Once written, only `used_at` may be set, once. The token is
32 random bytes, base64url without padding; the link is `<origin>/register/<token>`
(`server/auth/auth.go:159-186`). Lifetime default 1 h, at most 7 days. Audit rows show
only `{user_id, expires_at, used}`. Since v0.5.8: issuing a link marks the user's older unused
links used in the same commit (`voidLinks`, `server/auth/auth.go:188-199`), so at most one link
per user is valid; suspending the user does the same (§13.2.3); and used or expired links are
deleted by the hourly maintenance job (§13.9). Unwatched (§13.2.2).

### 13.2.13 `key` (CA and signing keys)

| Field | Type | Meaning |
|---|---|---|
| `id` | string | NewID; also the AEAD associated-data name (§13.7). |
| `purpose` | string | `root`, `intermediate`, `ssh-user-ca`, `ssh-host-ca`, `coordinator-identity`, `route-assertion`, `relay-ticket`. |
| `tranche_id` | string, omitempty | Required for `intermediate`, `ssh-user-ca`, `ssh-host-ca`. |
| `cert` | bytes, omitempty | DER certificate (X.509 keys). |
| `public_key` | bytes | PKIX DER SubjectPublicKeyInfo (X.509 keys) or 32-byte raw Ed25519. |
| `sealed` | bytes | KEK-sealed private key (§13.7). |
| `not_before`, `not_after` | time, omitzero | X.509 keys. From v0.5.11 also on a `relay-ticket` key made by rotation: `not_before` is when the key before it stops being accepted by relays (01 §8.2). |
| `created_at` | time | |

Keys are insert-only (any update is rejected); old intermediates are kept after rotation. Audit
rows show only `{purpose, tranche_id, not_after}`.

Inventory: one `root` (ECDSA P-256, 10 years), one `coordinator-identity`, one
`route-assertion`, one or more `relay-ticket` (Ed25519 each; more than one from v0.5.11 after
`relay rotate-ticket-key`, the newest by `created_at` signing); per non-relay tranche one `ssh-user-ca`
and one `ssh-host-ca` (Ed25519, never rotated) and one or more `intermediate` (ECDSA P-256,
90 days, capped at the root's expiry); the relay tranche has intermediates only. Certificate
profiles are in 01. The authority signs with the first intermediate (newest first) whose
validity covers now (`server/ca/ca.go:413-424`). The coordinator's mesh TLS key (§13.8) is **not** a `key`
row: it is generated in memory and never stored.

### 13.2.14 `policy`, `sshlog`, `hoststate`

- `policy` (one row, id `policy`): `{"id":"policy","policy":{"rules":[{from, to, ports, ssh_as?,
  require_touch?, ssh_forwarding?}]}}` with references in `kind:id` form (`*`, `self`,
  `user:<id>`, `group:<id>`, `node:<id>`, `tranche:<id>`). `ssh_forwarding` (bool, omitempty) is
  new in v0.3.x and requires a non-empty `ssh_as` (`policy.Validate`). Default at init: one rule
  `from "*"`, `to "self"`, ports tcp/1-65535 and udp/1-65535 (`core/policy/policy.go:55-61`).
  Semantics in 04 and 09. A v0.2.x coordinator reading a v0.5.12 policy row ignores
  `ssh_forwarding`. Since v0.5.8 every `ssh_as` entry must be a login name
  (`validate.LoginName`, `core/validate/validate.go:65-82`): 1–32 bytes of ASCII letters,
  digits, `.`, `_`, `-`, not starting with `-`; `policy.Validate` refuses anything else
  (`rule <n> ssh_as: …`).
- `sshlog` (journal table, no foreign keys): `id`, `kind` (`user`|`host`), `node_id`,
  `target_id` (omitempty), `principals` (for user certificates the target-bound
  `login@<fqdn>` and, since v0.5.7, nothing else; v0.3.x–v0.5.6 added the plain login for
  targets that looked legacy; 09), `key_id`, `touch` (omitempty), `touch_window` (bool,
  omitempty; **new in v0.5.9**: no touch was asked for this certificate because an earlier touch
  for the same source node, target and login covered it; the commit's actor is that touch's
  approver; 09), `issued`, `expires` (09). Since v0.5.8, when the store can't commit the row the
  certificate is still issued, the whole record is written to the process log at error level
  (`SSH CERTIFICATE ISSUED WITHOUT A STORE RECORD: this line is its record`) and the coordinator
  reports itself unhealthy until restarted (`recordSSH`, `server/coord/ssh.go:388-419`; §13.6.1).
- `hoststate` (id `host`): `classical_auth_sunset` string, the sunset value seen at the last
  start (§13.11).

---

### 13.2.15 `retiredcerts` (new in v0.4.0)

The unexpired certificates of deleted nodes, kept so they stay on the revocation list
(`server/db/db.go:150-158`, table at `server/db/db.go:566-569`):

| Field | Type | Rules |
|---|---|---|
| `serial` | string | Row id; lowercase hex, as in `revoked_serials`. |
| `not_after` | time | The certificate's NotAfter; the row stops contributing once `now ≥ not_after`. |
| `node_id`, `node_name` | string | The deleted node (informative). |
| `retired_at` | time | When `node delete` ran. |

Rows are written only by `node delete` (`RetireNodeCerts`, `server/coord/netmap.go:556-582`),
which first deletes every row whose certificate has expired; nothing else prunes the table.
Since v0.5.8 the rows written are the deleted node's live certificates (§13.2.8: superseded
node certificates included) plus its unexpired `revoked_certs`.
`Snapshot` (`server/coord/coord.go:464-466`) passes the rows to `revokedSerials`.

### 13.2.16 `dnsrecord` (new in v0.5.0; outside names since v0.5.1)

Operator-defined DNS names (`core/model/model.go:842-916`, table and checks at
`server/db/db.go:616-698`): names under the mesh domain and, since v0.5.1, **overrides** of any
other name. An override answers for its name and every name under it, ahead of any resolver.
Delivery to nodes is in 04 §5.1.

| Field | Type | Rules |
|---|---|---|
| `name` | string | Row id. Lowercase, no trailing dot, a valid domain (`validate.Domain`). Never `mesh_domain` itself. Under `mesh_domain`: not `hyperspace.<mesh_domain>`, not a tranche zone `<t>.<mesh_domain>`, not an existing node's FQDN. Outside it (v0.5.1): must not contain `mesh_domain` (be a parent of it), and must not be, or be a parent of, `control_host`, `webauthn_rp_id`, `gate_domain` or (when set) `relay_domain` (`dns name "<n>" would override …`). |
| `nodes` | []string, omitempty | Node ids (foreign keys: a node can't be deleted while a record points at it). Each must have a mesh address (relays can't be targets). Distinct, non-empty. |
| `addrs` | []string, omitempty | IP literals (A for IPv4, AAAA for IPv6); not multicast, zoned or IPv4-mapped; distinct; none inside any `mesh_cidr` prefix (name the node instead). Since v0.5.1 `0.0.0.0` and `::` are allowed (they block the name; v0.5.0 refused them). |
| `tranches` | []string, omitempty | Tranche ids (foreign keys) limiting which nodes receive the record; empty: all. |
| `comment` | string, omitempty | Why the record exists; ≤ 500 bytes, no control characters. |
| `created_by`, `updated_by` | string | Store actor (`host:<user>` for host commands). |
| `created_at`, `updated_at` | time | |

`nodes` and `addrs` together hold 1–16 targets. Node rows are checked the other way too: a
node can't be inserted, renamed or moved to another tranche if its new FQDN is a record's
name (`server/db/db.go:845-851`).

### 13.2.17 `dnssettings` (new in v0.5.0)

One row, id `dns` (`server/db/db.go:67-136`). Without the row the defaults apply: Google
`8.8.8.8:53`, `8.8.4.4:53`, then Cloudflare `1.1.1.1:53`, `1.0.0.1:53`.

| Field | Type | Rules |
|---|---|---|
| `id` | string | Always `dns`. |
| `upstreams` | []string (`ip:port`) | 1–8 resolvers, in order; not unspecified, loopback, multicast, zoned or IPv4-mapped; port non-zero; distinct. Empty only with `off`. |
| `off` | bool | Nodes keep their own resolvers (maps carry no `dns_upstreams`). |
| `comment` | string | ≤ 500 bytes. |
| `updated_by`, `updated_at` | string, time | |

The resolved list (`DNSUpstreams`, `server/db/db.go:97-106`) is the map's `dns_upstreams`
for every node.

### 13.2.18 `tombstone` (new in v0.5.8)

What is kept of a deleted node for relays (`server/db/db.go:160-174`, table at
`server/db/db.go:571-581`): its WireGuard key, which relays must go on refusing until the relay
tickets the node was last issued have expired (08).

| Field | Type | Rules |
|---|---|---|
| `node_id` | string | Row id. No foreign key (the node is gone). |
| `node_name` | string | Informative. |
| `wg_pubkey` | bytes | Exactly 32 bytes. |
| `tranche_id` | string, omitempty | **New in v0.5.11.** The tranche the node was in: only relays serving it get the key in their denylist (08). Absent on older rows: every relay gets it. |
| `deleted_at` | time | When `node delete` ran. |
| `until` | time | After `deleted_at`; `deleted_at` + 24 h (`api.NetMapLeaseValid`). |

Written only by `node delete` (`RetireNode`, `server/coord/netmap.go:528-554`), which first
deletes every tombstone whose `until` has passed; deleted relay-tranche nodes get none (their
WireGuard key registers nowhere). A coordinator MUST keep a deleted node's key on the relays'
denylist for as long as a ticket issued to that node can still be valid.

### 13.2.19 `renewal` (new in v0.5.8)

A node's last certificate renewal, kept so that a renewal asked again with the same certificate
gets the same chain back instead of a refusal or a second certificate (03 §7;
`server/db/db.go:176-191`, table at `server/db/db.go:583-601`).

| Field | Type | Rules |
|---|---|---|
| `node_id` | string | Row id. No foreign key; `node delete` removes the row. |
| `from` | string | Serial (hex) of the certificate the renewal was asked with; non-empty. |
| `serial` | string | Serial of the certificate issued; non-empty. |
| `chain` | array of bytes | DER: node certificate, intermediate; non-empty. |
| `not_after` | time | The issued certificate's NotAfter. |
| `at` | time | When it was issued. |

Replaced by the node's next renewal; each renewal also deletes other nodes' rows whose
`not_after` has passed. Unwatched. Audit rows show only `{node_id, from, serial, not_after}`.

### 13.2.20 `restore` (new in v0.5.8)

One row, id `restore`, written by `hyperspace restore` (commit `restore`, §13.3.4;
`server/db/db.go:192-219`): `{"id":"restore","at":<time of the restore>,"seq":<the backup's
store sequence>}`. For 7 days after `at` a node presenting a certificate the restored store has
no record of may renew with it, if the certificate is newer than the one on record and names the
node's recorded owner, tranche and FQDN (03 §7). Unwatched.

## 13.3 Store semantics

Source: `server/store/*.go`.

### 13.3.1 Transactions and integrity (normative in effect)

Every change is one transaction with an **actor** and an **action name**. At commit the store
checks, against the merged state, for every written row: append-only tables (the journal
tables `sshlog` and `audit`) can't be changed or deleted; row validation (§13.2); unique keys;
foreign keys in both directions (a referenced row can't be deleted; every reference must
resolve). Any failure rejects the whole transaction; errors are joined into one message prefixed
`store: constraint violated:`. A transaction whose writes equal the stored bytes commits
nothing and writes no audit row. A commit whose log record would exceed the 256 MiB frame limit
is refused before anything is written (`store: record too large: commit "<action>" is <n>
bytes`; new in v0.3.x — v0.2.x could write a record it could not read back).

**Watch sequence (normative in effect; new in v0.3.x, narrowed in v0.5.8).** Besides the commit
sequence `seq`, the store tracks the sequence of the last commit that changed a **watched**
table: any table that is neither a journal table nor unwatched (§13.2.2). Long-polls wake only
on such commits and map versions are built from it (03 §5.5, `Store.Watch`,
`server/store/store.go:432-444,576-599`). A commit that writes only journal rows (plus its
audit row) — `ssh.host-cert`, `ssh.cert` without a touch — or only unwatched rows — a sign-in
(`session.create`), a key rename, a registration link, a relay usage report, `node.renew.used`,
`auth.prune` — changes no map version. (v0.3.x–v0.5.7 counted every non-journal table.) A
replacement coordinator SHOULD likewise not wake every node for writes that change no map,
relay configuration or gate configuration.

**Store health (informative; v0.5.8, `server/store/health.go`).** A snapshot that fails after a
commit no longer fails the commit (up to v0.5.7 `Update` returned an error that callers took for
a failed commit): the failure is logged, shown by `hyperspace status` (§13.6.1) and retried
after 1 min, doubling to at most 1 h; a state too large for one frame stops snapshots and
backups until restart while commits stay durable in the log. An I/O failure in the log or
journal makes the store refuse every later commit until restart (as before). `/healthz` (02)
reports a store that doesn't answer.

A replacement coordinator MUST enforce the same constraints; how it stores them is its own
affair.

### 13.3.2 Audit log (informative format; the existence of an audit trail is normative per spec §3)

Each commit appends one `audit` row in the same atomic record:

| JSON name | Type | Meaning |
|---|---|---|
| `seq` | uint64 | Commit sequence number. |
| `time` | time | Commit time (UTC). |
| `actor` | object | `user_id`, `credential_id`, `auth_class`, `host` (all omitempty). |
| `action` | string | e.g. `init`, `init.pki`, `tranche.add`, `tranche.relay`, `node.enroll`, `node.renew`, `node.service-cert` (new), `node.status.quarantined`, `node.transfer`, `node.demote`, `ca.rotate`, `relay.usage`, `ssh.cert`, `ssh.host-cert`, `session.create`, `host.env`, `config.set`. |
| `changes` | array | `{table, id, before?, after?}`; `before`/`after` are the row JSON (redacted for `reglink` and `key`), absent for insert/delete. |

Actor conventions: host shell `{"host":"host:<user>@<hostname>"}`; maintenance job
`{"host":"hyperspace:maintenance"}`; node API `{"user_id":<owner>,"host":"node:<node id>"}`;
signed-in user `{"user_id","credential_id","auth_class"}`.

Since v0.3.x the audit log is a journal table (§13.3.3): it is no longer in memory or in
snapshots. `hyperspace audit` and the account page's sign-in list read it newest first; the
account page looks only at the newest 2000 journal entries (02 §8.2), and `hyperspace audit` may
read every journal file on disk. Rotated segments beyond the newest 16 are deleted, so the
on-disk audit trail is bounded (about 16 × 16 MiB plus the current file); archiving older
`journal.*` files is the operator's job (spec §3).

### 13.3.3 On-disk format (normative (data-compat))

Directory layout: 12 §12.5.3. The process takes an exclusive non-blocking `flock` on `lock`;
a second opener fails (`store: <dir> is in use by another process`).

Frame (`log` records, `snapshot` and journal files; `server/store/wal.go:15-45`):

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic `SSR1` (ASCII). |
| 4 | 4 | Payload length, uint32 little-endian (≤ 256 MiB; v0.3.x and later also refuse to *write* more). |
| 8 | 4 | CRC-32C (Castagnoli) of bytes 0–7, LE. |
| 12 | 4 | CRC-32C of the payload, LE. |
| 16 | n | Payload: JSON. |

Log record payload: `{"seq":N,"time":T,"ops":[{"t":<table>,"id":<id>,"v":<row JSON>},…]}`; a
delete op has no `v`. The audit row is the last op. Records are appended and fsynced per commit.
Journal-table rows (`audit`, `sshlog`) are in the log record like any other op.

Snapshot payload: `{"format":1,"seq":N,"time":T,"tables":{<table>:{<id>:<row JSON>}}}`, the
**non-journal** tables (v0.3.x; v0.2.x snapshots also held `audit` and `sshlog`). Since
v0.4.1 tables with no rows are left out (`server/store/store.go:639-661`); opening creates
every schema table anyway, so readers MUST treat a missing table as empty. Written
atomically (temporary `.tmp-snapshot-*`, fsync, rename, fsync dir), then the log is replaced by
an empty file. Taken every 1000 commits and when the store is closed (if anything changed).
Before the log is reset, the journal is fsynced.

**Journal files (new in v0.3.x; `server/store/journal.go:19-38`).** Every commit appends one
frame to `<data>/journal` with payload
`{"seq":N,"ops":[{"t":<table>,"id":<id>,"v":<row JSON>},…]}`: the commit's journal ops (its
`sshlog` rows, if any, then its audit row). The journal is **not** fsynced per commit — the same rows are in the fsynced log
record — but before every snapshot, at rotation and on close. When `journal` reaches 16 MiB it is
renamed `journal.NNNNNN` (6 decimal digits, one more than the highest existing number, starting
at `000001`) and a new empty `journal` is started; rotated files beyond the newest **16** are
deleted. `journal.000000` holds rows migrated from an older store (§13.5). Readers go newest
first: `journal`, then `journal.NNNNNN` by descending number; the newest 2048 entries are cached
in memory.

Open/replay: load the snapshot (it must be one whole valid frame with `format` 1, else
`store: corrupt data`); journal-table rows found in it (a v0.2.x snapshot) are queued for
migration (§13.5); replay log records, skipping those with `seq` ≤ the snapshot's, requiring
each next `seq` to be exactly previous + 1. A final record that is incomplete, or fails its
payload CRC at the very end of the file, or trailing all-zero bytes, is a *torn tail*: it is
discarded (and logged). Damage followed by more data is corruption: the store refuses to open.
Then the journal is opened (a torn final frame of `journal` is truncated; other damage in it is
corruption; damage in a rotated segment is reported as `store: corrupt data` when that segment
is read) and every replayed log record with journal rows and a `seq` above the journal's
last frame is appended again, so a crash between the log fsync and the journal write loses
nothing.
A table name the schema doesn't know (in the snapshot, or in a log record newer than it) is
corruption, so a coordinator cannot open a store in which a version with additional tables has
written rows to them (§13.5).

### 13.3.4 Backups and restore (normative (data-compat))

`hyperspace backup [-dir DIR] [-keep N]` (`server/hostctl/commands.go:752-791`,
`server/store/store.go:717-760`): pin one moment — a consistent full snapshot (same payload and
frame as `snapshot`, but naming **every** state table, empty ones included, and without touching
the log) and the journal files at their present length: the whole current `journal` file plus
rotated files, newest first, as long as the total stays ≤ 64 MiB, written oldest first — seal
it, and write `<dir>/hyperspace-<UTC YYYYMMDDTHHMMSSZ>-seq<N>.ssbk` (mode 0600; dir default
`<data>/backups`, created 0700). Since v0.5.8 writers are held off only while the moment is
pinned, not while it is encoded, and the time in the name is the **snapshot's** time (the same
value the sealed header and the snapshot payload carry; up to v0.5.7 it was the time the command
finished, a moment later).

Output (v0.5.9, `server/hostctl/commands.go:777-779`): exactly one line, the new file's path. The
installed backup unit passes the whole output to the upload hook as one argument (12 §12.6.3),
so a replacement MUST print nothing else on success. (v0.5.8 also printed a line about pruned
backups, which broke the upload.)

Local pruning (v0.5.8, `server/hostctl/commands.go:802-833`): after writing, all but the newest
`-keep` (default 30; 0 keeps all) regular files in `<dir>` named `hyperspace-*.ssbk`, by name
order, are removed; what was removed goes to the server's log.

File format (`server/ca/kek.go:126-216`). Written by v0.5.8 and later:

| Offset | Size | Content |
|---|---|---|
| 0 | 6 | ASCII `SSBK2\n` |
| 6 | 4 | Header length `h`, uint32 **big-endian**, ≤ 4096 |
| 10 | `h` | Header: JSON `{"format":2,"seq":<snapshot seq>,"time":<snapshot time, UTC>}` (Go `encoding/json` of `BackupHeader`), readable without the KEK |
| 10+`h` | 12 | AES-GCM nonce |
| 22+`h` | rest | AES-256-GCM ciphertext + 16-byte tag of the plaintext: the framed snapshot followed by zero or more journal frames; key = KEK, AAD = ASCII `subspace-backup:2\n` followed by the header bytes exactly as written |

Written up to v0.5.7, and still read:

| Offset | Size | Content |
|---|---|---|
| 0 | 6 | ASCII `SSBK1\n` |
| 6 | 12 | AES-GCM nonce |
| 18 | rest | AES-256-GCM ciphertext + tag of the same plaintext; key = KEK, AAD = `subspace-key:backup` |

A reader MUST refuse any other magic, an `SSBK2` header that is longer than 4096 bytes, runs
past the file, is not JSON or whose `format` is not 2, and — after decryption — an `SSBK2`
header whose `seq` or `time` differs from the `seq` and `time` of the snapshot payload inside
(`server/cmd/hyperspace/restore.go:118-121`). The header is bound to the content by the AAD: a
file whose header was changed, or moved onto another backup, does not open. The KEK is never in
the backup.

Restore (`hyperspace restore <backup-file> [-data DIR] [-newer-than REF [-allow-older]]`,
`server/cmd/hyperspace/main.go:511-566`, `server/cmd/hyperspace/restore.go`,
`server/store/store.go:784-821`):

1. Decrypt; read the snapshot's `seq` and `time`; print `Backup: store seq <N>, snapshot taken
   <RFC 3339> (format <1|2>).`
2. **Age check (v0.5.8).** The file name vouches for nothing (whoever can write to the backup
   store can put an older backup under a newer name; restoring it would bring back revoked
   nodes, suspended users and removed keys), so the comparison uses the sealed `seq` and `time`.
   `-newer-than REF` takes `seq:N`; an RFC 3339 time or `YYYY-MM-DD` (UTC); or a backup file
   name or path of the form `hyperspace-<time>-seq<N>.ssbk`. The backup is *older* when: for
   `seq:N`, its seq < N; for a time or a name, its snapshot time is more than 1 min before the
   reference time; for a name also when its seq is lower than the name's and its time is less
   than 1 s after the name's. An older backup is refused unless `-allow-older` is given (then a
   WARNING is printed). `-allow-older` without `-newer-than` is an error. Without a reference
   nothing is refused and a reminder to check is printed.
3. Require an empty or absent target directory; check the snapshot frame, that the rest is a
   sequence of whole valid frames, `format` 1 and that every table is known; write the snapshot
   as `snapshot` and the journal frames (if any) as `journal`.
4. Open the store and unseal the keys to prove the KEK matches.
5. **(v0.5.8)** Commit `restore` (actor `host:<user>@<host>`): the `restore` row (§13.2.20).

Because the root, intermediates and coordinator identity are restored unchanged, nodes and
relays reconnect without re-enrolling; a node that renewed its certificate after the backup was
taken renews again on first contact during the next 7 days (§13.2.20, 03 §7). Audit history
older than what the backup held is only in the archived `journal.*` files.

**Interop note (data-compat):** a v0.5.12 coordinator restores v0.2.x backups (snapshot only; the
audit and SSH-log rows in it are migrated on first open) and every `SSBK1` backup. A v0.2.x
coordinator refuses a v0.3.x-or-later backup that carries journal frames (it requires the
snapshot frame to be the whole file: `backup fails its checksum`). A v0.5.7 or older coordinator
refuses every `SSBK2` backup (`ca: not a hyperspace backup`), and, because backups name every
table, would refuse its content too (`backup has unknown table`).

---

## 13.4 `hyperspace init` (normative in outcome)

Source: `server/cmd/hyperspace/main.go:106-206`, `server/db/init.go`,
`server/coord/coord.go:246-273`, `server/coord/relay.go:54-98`.

Requires `-admin` and `-mesh-cidr`. Steps, in order:

1. Build the deployment (`-rp-id` defaults to `-control-host`) and run `Deployment.Check`.
2. Load `.env` (§13.11). If the KEK file does not exist, create its directory (0700) and a new
   KEK file (§13.7). Load the KEK.
3. Open (create) the store.
4. Commit `init` (actor `host:<user>@<host>`): fail with `db: already initialized` if a config
   row exists; insert the config row; insert the first admin user (`status:"active"`,
   `roles:["admin"]`, no enroll tranches).
5. Commit `init.pki`: create and insert the root CA (name-constrained to `mesh_domain`, with
   `control_host` and `gate_domain` excluded, and — new in v0.3.x — IP SANs permitted only
   inside the `mesh_cidr` prefixes; 01), the coordinator identity key and the
   route-assertion key; insert the default policy. Fails if a root already exists. (Roots made
   by older versions keep DNS-only constraints; a root is never replaced.)
6. `EnsureRelay`: create the relay-ticket key (commit `ca.relay-ticket-key`) and the relay
   tranche with its intermediate constrained to `relay.<mesh_domain>` (commit
   `tranche.relay`).
7. Record the host settings (commit `host.env`).
8. Issue the admin's registration link (commit `user.register-link`, lifetime `-link-ttl`,
   default 24 h, max 7 days).
9. Close the store (final snapshot). With `-chown USER` (as root): chown every path under the
   store directory and the KEK file to that user.

Init creates **no user tranches**: an admin creates them afterwards with `tranche add` (the
output suggests `core` level 0, `cloud` level 1 routable, `edge` level 2 exposed routable,
`gate` level 3 gate). It creates no `svc-relay` user (made on the first relay approval) and no
SSH CAs for the relay tranche. The first admin may enroll nodes only after `user tranches
<admin> +<tranche>`.

## 13.5 Startup and migrations (normative for coordinators that take over older stores)

On every `hyperspace serve` (`server/cmd/hyperspace/main.go:251-447`), before serving:

0. **Host file check (v0.5.8, normative for a drop-in coordinator host;
   `server/cmd/hyperspace/hostcheck.go:20-111`, `server/hostenv/hostenv.go:117-160`).** `serve`
   refuses to start (`refusing to start: …`) unless: the `.env` file, if it exists, is a regular
   file, not writable by group or others, and owned by root or by the process's effective uid;
   and the KEK file is a regular file with mode exactly 0400 owned by the process's effective
   uid. (Up to v0.5.7 the KEK check was a logged warning and `.env` was not checked.) From
   v0.5.11 also: every directory above `.env` and above the KEK file (after resolving links)
   must be owned by root or the effective uid and not writable by group or others unless it is
   sticky (as `/tmp`); and the backup upload hook `backup-upload` beside `.env`, if present,
   must be a regular file (not a link) owned by root or the effective uid and not writable by
   group or others. Host commands run without a server make the same check from v0.5.11
   (§13.6); `init` and `restore` don't.
1. Load `.env`; log a warning if the sunset was defaulted and for each unknown variable.
2. Load the KEK; open the store (log `seq`, snapshot seq, replay count, `migrated_to_journal`
   count, torn tail), including the journal migration below; refuse with
   `store is not initialized; run hyperspace init` if there is no config row. **Clock check
   (v0.5.8, informative):** a warning is logged (`the host clock looks wrong: …`) when the clock
   reads more than 2 min before the newest commit or snapshot in the store, or (Linux,
   `adjtimex`) the kernel reports it unsynchronized (`server/hostenv/hostenv.go:98-115`,
   `server/hostenv/clock_linux.go`). Startup continues. The installed unit is ordered after
   `time-sync.target` since v0.5.9 (12 §12.6.3).
3. Unseal the authority: every key except the root is unsealed and kept in memory; the root
   stays sealed and is unsealed only while signing an intermediate or the mesh TLS certificate.
4. `EnsureRouteKey`: if no `route-assertion` key exists (stores from before zeropoint support),
   create one (commit `ca.route-key`).
5. `EnsureRelay` (stores from before relays): create the relay-ticket key if missing and the
   relay tranche + intermediate if missing. Idempotent.
6. Record the host settings; if the sunset changed since the last start, log a warning (with
   whether it was postponed).
7. Log the classical-auth sunset status; log CRITICAL when any admin lacks a PQ credential and
   30 days or fewer remain before the cutoff (`server/auth/sunset.go:113`). In v0.5.12 every
   credential is classical, so this fires from 30 days before the cutoff onward (also after
   it has passed) whenever an active admin exists (informative).
8. Start the maintenance jobs (§13.9; the first run rotates due intermediates, issues the
   mesh TLS certificate and prunes sessions and links). Outside `-dev` mode, issue the mesh TLS
   certificate (§13.8) — failure aborts startup with `mesh TLS certificate: …` — and then
   serve.

Since v0.5.8 a key for the made-up credentials shown for unknown usernames at sign-in (02) is
derived at every start as HMAC-SHA-256(key = HMAC-SHA-256(key = KEK, `subspace-kek-derive-v1`),
message = `sign-in decoys`) (`server/ca/kek.go:67-92`, `server/cmd/hyperspace/main.go:241-244`);
nothing is stored. (Informative: only its stability across restarts and restores is
observable.)

**`-withhold-from-old-clients`** (v0.5.8, default false): see 04 for what it changes in maps.
Without it `serve` logs at start that clients older than v0.5.8 are still told the names and
addresses of the peers they may only answer.

Other compatibility in the data model: tranche rows carrying the obsolete `may_relay_for` field
load fine and lose it on the next write; credentials without `position` sort by `created_at`;
tranches without `last_ip4` start the round-robin cursor at their highest used address
(§13.10); nodes without `node_cert_not_after` fall back as described in §13.2.8.

**Journal migration (new in v0.3.x; `server/store/store.go:234-286,396-417`).** When a store's
snapshot still holds `audit` or `sshlog` rows (written by v0.2.x), the first v0.5.12 open:

1. writes them, in id order, as journal frames into `journal.000000` (atomically, only if that
   file does not exist yet): audit rows keep their commit `seq`, SSH-log rows get `seq` 0; one
   row per frame;
2. appends journal rows from log records newer than the journal (as on every open);
3. takes a snapshot without the journal tables, so the rows now live only in the journal.

The count is logged as `migrated_to_journal`. A crash between steps 1 and 3 repeats steps 2–3 on
the next open without rewriting `journal.000000`.

> **Resolved (from upstream history, not the v0.5.12 source):** the v0.1.4 store defines tables
> `config hoststate tranche user credential session group node pinhole reglink key policy sshlog
> route`; v0.2.x defines exactly those plus `relay` and `relayusage`, v0.3.x the same set, and
> v0.4.0 adds `retiredcerts`, v0.5.0 `dnsrecord` and `dnssettings`, v0.5.8 `tombstone`,
> `renewal` and `restore`. A v0.5.12 coordinator
> therefore opens every earlier store. An older coordinator refuses a snapshot naming a table
> it doesn't know (`ErrCorrupt`). v0.4.0 snapshots name every table, so a store a v0.4.0
> coordinator wrote can't be downgraded without a pre-upgrade backup. v0.4.1 and later leave
> empty tables out: a v0.4.x coordinator opens a v0.5.x store while `dnsrecord` is empty and
> no `dnssettings` row exists (and the v0.5.8 tables are empty), and v0.3.x additionally needs
> `retiredcerts` empty (no node
> deleted while its
> certificates were unexpired). A v0.1.x coordinator
> refuses a store written by v0.2.0 or later (§13.3.3), so that downgrade requires a pre-upgrade
> backup. The v0.1.0 build is untagged, so its exact table set was inferred, not checked.

**Interop note (downgrade from v0.5.8 or later to v0.5.0–v0.5.7).** A v0.5.7 or older
coordinator refuses a store once any of `tombstone`, `renewal` or `restore` holds a row. Every
certificate renewal writes a `renewal` row (§13.2.19) and nodes renew about every four days, so
in practice a store that a v0.5.8-or-later coordinator has served for a few days cannot be
opened by an older one: rolling back means restoring a backup taken **before** the upgrade (an
older coordinator can't read newer backups either, §13.3.4). Row fields an older coordinator
doesn't know (`node_certs`, `prev_cert_*`, `cross_origin`, `compress`, `touch_window`) are
ignored on load and lost when it next writes the row; `restrict_scope` is kept but not enforced
before v0.5.8. A v0.5.0 coordinator also refuses to *write* a `dnsrecord` row with a name
outside the mesh domain or an unspecified address (§13.2.16).

**Interop note (downgrade v0.3.x → v0.2.x, derived from the v0.2.1 store code; a store with
rows in any table added since is refused, see above):** a v0.2.x
coordinator can open a v0.3.x store directory (same tables; it ignores the new row fields and
the journal files), but it sees only the audit/SSH-log rows of log records written since the
last v0.3.x snapshot — the rest of the history stays in the `journal*` files, which v0.2.x
neither reads nor rotates — and it puts new audit rows back into its snapshot. Upgrading again
migrates those rows only if `journal.000000` does not exist yet; otherwise they are dropped from
the snapshot without being copied (step 1 is skipped). A v0.2.x coordinator also refuses later
backups that carry journal frames (§13.3.4). Prefer restoring a pre-upgrade backup.

---

## 13.6 Admin command surface (host commands)

All administration in v0.5.12 is through host commands run on the coordinator host (12
§12.3.6); the web UI has no admin pages (02). Host-shell access is the trust root (spec §3d), so
host commands need no key touch. Records that need a user as creator (pinholes, routes) are
attributed to the **first admin user in id order** (`hostUserID`, `server/hostctl/commands.go:891-900`); the
audit row names the host actor. Unless stated, each mutating command is one commit with action
name in parentheses.

**Audit actor (v0.5.8; `server/hostctl/hostctl.go:122-173`, `server/hostctl/peercred_linux.go`).**
For a command that arrives over the control socket (12 §12.3.6), the actor is
`host:<user>@<hostname>` where `<user>` is the name of the **socket peer's uid** as the kernel
reports it (`SO_PEERCRED` on Linux; `uid<N>` when the uid has no name, `unknown` when the
credentials can't be read) and `<hostname>` is the server's. The `caller` field of the request
is overwritten and never trusted. (Up to v0.5.7 the audit entry named whoever the request said
it was.) A replacement coordinator MUST take the audit actor from the connection, not from the
request. Commands run directly against the store (no server running) use the invoking process's
own user.

**Without a server (v0.5.11; `server/cmd/hyperspace/main.go:484-494`,
`server/cmd/hyperspace/privs.go:12-73`).** A host command run as root when no server is running
first switches the whole process (no supplementary groups) to the owner of the store directory
when that is not root, and refuses if it can't (`the server is not running; running as root in
<dir>, which uid <n> owns, is refused, …`); it then makes the host file check of §13.5 step 0
before opening the store. Until v0.5.10 such a command opened the store as root, unchecked.

### 13.6.1 `status`

Prints (`server/hostctl/commands.go:913-974`): since v0.5.8 one `UNHEALTHY: <problem> (<n>
times since <RFC3339>)` line per problem the running coordinator has raised (e.g. SSH
certificates issued without a store record, §13.2.14; a problem stays until restart);
`store seq N`; since v0.5.8 `  STORE <condition>` when the store is not healthy (§13.3.1);
the classical-auth sunset (`last day <date> UTC (cutoff <RFC3339>)`, `
[default]` if defaulted, then `PASSED: …` or `<n> days left`); users without a PQ credential and
whether every admin has one; a CRITICAL line when admins would be locked out; the soonest
intermediate expiry; each active route whose review is due within 30 days; since v0.5.8
`route <host> is NOT SERVED: <error> (correct it with: hyperspace route edit <host> ...)` for
each active route whose rules don't parse (§13.2.10), and for each node with status `active`
(relays included) whose keys expire within 30 days `node <name> (<tranche>): keys expire
<date>, <note>: hyperspace node reauthorize <name>` — `<note>` is `<n> days left` (≤ 30 days),
`<n> days left!` (≤ 7 days), `<n> hours left!!` (≤ 24 h) — or `node <name> (<tranche>): keys
EXPIRED on <date>; it is out of the mesh until: hyperspace node reauthorize <name>`; and
`<u> users, <t> tranches, <n> nodes`.

### 13.6.2 Users

- `user add <username> [-admin] [-display NAME] [-ttl 1h]` (`user.add`): insert user with
  `roles` `["admin"]` or `["member"]`, then issue a registration link (separate commit) and print
  `Registration link for <u> (valid until <RFC3339>, works once):` + the link.
- `user register-link <username> [-ttl 1h]` (`user.register-link`): new link; the user must be
  active. Since v0.5.8 the user's older unused links are voided in the same commit (§13.2.12);
  before, they stayed valid until they expired.
- `recover <admin-username> [-ttl 1h]`: same as `register-link` but refuses non-admins
  (break-glass).
- `user list`: table `USER ROLES STATUS KEYS MAY ENROLL INTO`; KEYS is `<active> (pq <n>)`.
- `user tranches <username> [+t|-t …]` (`user.tranches`): add/remove tranche names in
  `enroll_tranches`; prints `<u> may enroll into: <names>`.
- `user suspend|resume <username>` (`user.suspended` / `user.active`). Since v0.5.8 `suspend`
  also deletes the user's sessions and voids the user's unused registration links (§13.2.3).

### 13.6.3 Tranches

- `tranche add <name> -level N [-exposed] [-routable] [-gate] [-desc TEXT] [-subnet CIDR]`
  (`tranche.add`): `-level` required (≥ 0). From v0.5.11 a name a node holds is refused (§13.2.7). Generates the intermediate (constrained to
  `<name>.<mesh_domain>`, signed by the root), SSH user CA and SSH host CA, then in one commit
  inserts the tranche (`exposed` = `-exposed` or `-gate`; subnet = `-subnet` or the first free
  /16, §13.10) and the three keys. Prints `tranche <name>: level N, subnet <cidr>, zone
  <name>.<mesh_domain> (intermediate CA and SSH CAs created)`.
- `tranche list`: table `TRANCHE LEVEL SUBNET FLAGS NODES CA EXPIRES`, sorted by level; SUBNET
  `-` for the relay tranche; FLAGS from `exposed,gate,relay,routable`.

### 13.6.4 Nodes

- `node list`: table `NODE TRANCHE ADDRESS OWNER STATUS OS CLIENT NAT LAST SEEN KEYS EXPIRE
  ENROLLED WITH LAST KEY`. CLIENT (v0.5.8) is the client version the node last reported in a
  sync, `-` for relays and for nodes not heard from since the server started. LAST SEEN is from
  memory (relays: last usage report). KEYS EXPIRE carries the note of §13.6.1 in parentheses
  when 30 days or fewer remain (`(EXPIRED)` afterwards).
- `node quarantine|release|disable|enable <node>` (`node.status.<status>`).
- `node delete <node>` (`node.delete`, `server/hostctl/commands.go:248-273`): also deletes the
  node's `relay`, `relayusage` and (v0.5.8) `renewal` rows, records its unexpired certificates
  in `retiredcerts` (§13.2.15, since v0.4.0) and, since v0.5.8, its WireGuard key in `tombstone`
  (§13.2.18).
- `node rename <node> <new-name>` (`node.rename`, `server/hostctl/commands.go:274-293`). Since
  v0.5.8, if the name actually changes, every live certificate of the node is retired into
  `revoked_certs` in the same commit (they name the old FQDN, which another node may take at
  once). Prints `<old> is now <new>; it renews its certificate automatically`. From v0.5.11 the new
  name must not be reserved for nodes or a tranche's name (§13.2.8).
- `node reauthorize <node> [-days N]` (`node.reauthorize`, **new in v0.5.8**,
  `server/hostctl/commands.go:976-1016`): set `key_expires_at` to now + N days. N defaults to,
  and may not exceed, the tranche's key lifetime (90 days exposed, else 180); `-days` outside
  1..that is refused. Prints `<node>: keys now expire <date> (was <date>)`, a note when the node
  is not `active`, and a note about its certificate: expired but within 30 days (it renews by
  itself on next contact) or expired more than 30 days ago (it can't renew any more; delete and
  enroll again). Until v0.5.8 nothing could move the date and an expired node had to be deleted
  and enrolled again.
- `node restrict <node> [<target>,...|none]` (`node.restrict`, **new in v0.5.8**,
  `server/hostctl/commands.go:299-333`, `server/coord/policynames.go:171-202`): with one
  argument, shows the node's restriction; with targets (`self`, `user:NAME`, `group:NAME`,
  `node:NAME`, `tranche:NAME`, comma-separated; names resolved to ids), sets `restrict_scope`
  (§13.2.8); `none` clears it. `*` is refused.
- `node transfer <node> <username>` (`node.transfer`, `server/hostctl/commands.go:334-355`): the
  new owner must be allowed in the node's tranche and (v0.5.8) own fewer than 100 nodes. If the
  owner actually changes, the node's live certificates (§13.2.8) are retired into
  `revoked_certs` (fallback NotAfter now + 7 days) in the same commit.
- `node demote <node> <tranche>` (`node.demote`, `server/hostctl/commands.go:356-382`): set the
  tranche, allocate a new IPv4 address in it (§13.10, round robin, updating the tranche's
  `last_ip4`), clear `mesh_ip6`, and retire the node's certificates as for a transfer.
  Prints `<node> moved to <tranche> with address <ip>; it renews its certificate
  automatically`. The store refuses non-demotions, moves out of a gate tranche and moves that
  would strand a route (§13.2.8).

Renames, transfers and demotions change the node's identity (name, owner, tranche) without
reissuing its certificate; all three retire every certificate the node holds, so they are
listed in `revoked_serials` at once and relays (07/08) and zeropoint (11) refuse them. The node
learns of the change from a 409: since v0.5.8 a certificate that is in `revoked_certs`, or that
has expired, is good for `/node/renew` only and gets 409 on every other call
(`server/coord/renew.go:132-156,195-236`; 03 §7), and the client answers a 409 by renewing. **Interop note:** up to v0.5.7 a rename
retired nothing and caused no 409; the node kept presenting a certificate whose SAN was the old
FQDN until its client next renewed.

### 13.6.5 Pinholes

- `pinhole add <from-node|tranche:NAME> <to-node> <ports> -reason TEXT [-expires 30d]`
  (`pinhole.add`): ports parsed as in policy (`tcp/22`, `udp/53-54`, `tcp/*`, `*`,
  comma-separated). `-expires` is `<N>d` or a Go duration; at most 90 days (§13.2.9). Prints
  `pinhole <id[:8]>: …`.
- `pinhole list`: `ID FROM TO PORTS EXPIRES REASON` (expired ones included).
- `pinhole revoke <id-prefix>` (`pinhole.revoke`): the prefix must match exactly one pinhole.

### 13.6.6 Policy

- `policy show`: the policy with names (`{"rules":[{"from":"user:alice","to":"self","ports":
  ["tcp/*","udp/*"]}]}`), indented JSON; rules carry `ssh_as`, `require_touch` and (new)
  `ssh_forwarding` when set. Dangling ids print as `<ref> (missing)`.
- `policy set <file.json>` (`policy.set`): strict JSON (unknown fields rejected) of the named
  form; names resolved to ids; `ports` strings parsed as above; a rule with `ssh_forwarding`
  but no `ssh_as` is refused (`rule <n>: ssh_forwarding needs ssh_as`). Replaces the whole
  policy. (A v0.2.x `policy set` rejects files containing `ssh_forwarding`.)
- `policy test <from-node> <to-node> <proto/port>`: prints `ALLOW|DENY <from> -> <to> <port>
  (step: <step>)` and the reason (04).

### 13.6.7 Routes

- `route add <label> -to NODE:PORT [-https] -access public|user|mesh [-users a,b] [-groups g]
  -paths /p,/q [-methods GET,POST] [-body-limit 1048576] [-rate 10/s] [-jail 20/10m]
  [-cross-origin] [-compress] [-review 180d] [-gate-node NODE]` (`route.add`): scheme `http`
  unless `-https`; review = now + `-review` (`<N>d` or a duration, ≤ 180 days); gate =
  `-gate-node`, or the only gate tranche (error if there are zero or several). Since v0.5.8:
  `-methods` is upper-cased; `-cross-origin` and `-compress` set the new fields; `-rate`,
  `-jail` and `-methods` values that don't parse are refused (§13.2.10). `geo` and
  `deny_anonymizers` cannot be set from the CLI.
- `route list`: `ROUTE TARGET ACCESS PATHS RULES STATUS REVIEW BY`. RULES (v0.5.8) joins the
  methods with `+`, `rate <r>`, `jail <j>`, `cross-origin`, `compress`, or `-`; STATUS shows
  `not served (rules; see status)` for an active route whose rules don't parse.
- `route edit <label> [-paths /p,/q] [-methods GET,POST] [-body-limit N] [-rate 10/s]
  [-jail 20/10m] [-cross-origin=true|false] [-compress=true|false]` (`route.edit`, **new in
  v0.5.8**, `server/hostctl/commands.go:1112-1164`): changes only the rules given (an empty
  string clears methods, rate, jail or paths); at least one flag; the rules are checked whatever
  the route's status.
- `route disable|enable|delete <label>` (`route.<op>`).
- `route renew <label>` (`route.renew`): `renewed_at = now`, `review_at = now + 180 days`,
  `status = active`.

### 13.6.8 CA, audit, backup

- `ca status`: root CN, expiry, permitted/excluded names; then (new) `root CA IP constraints:
  permitted [...], excluded [...]`, or `root CA IP constraints: none (made before they existed;
  intermediates refuse IP SANs)` for older roots; table `TRANCHE INTERMEDIATE EXPIRES LEFT STATE`
  (`rotation due` when under 30 days).
- `ca rotate` (`ca.rotate` per tranche): rotate every tranche that is due (same as the hourly
  job, §13.9); prints `rotated: [names]`.
- `audit [-n 30] [-user NAME]`: newest first, at most `n` rows matching; columns `TIME (UTC)
  ACTOR KEY ACTION CHANGED` (CHANGED = table names). ACTOR is `<username>/<auth_class>[ via
  <host>]` or the host string; `-user NAME` keeps only rows whose actor is the user NAME
  (ACTOR starts with `NAME/`). Reads the audit journal newest first (§13.3.3); rotated
  segments are read only as far as `-n` needs (`server/hostctl/commands.go:518-566`). Deleted segments are
  gone.
- `backup [-dir DIR] [-keep N]`: §13.3.4.

### 13.6.9 Releases

`release list`, `release publish <dir>`, `release offer <version>`: see 10 (including the
removal of old releases, v0.5.8). From v0.5.11 `release publish` publishes exactly the manifest
and signature bytes it verified, reads nothing through a symbolic link out of the source
directory, and builds the copy in a fresh directory; the first release published creates the
release directory. Releases live in `<data>/releases` on disk, not in the store
(no audit rows).

### 13.6.10 Relays and config

- `relay list`: relays sorted by priority then name: `RELAY PRIORITY STATUS SERVES ENDPOINTS DAY
  EGRESS/CAP USED REGISTRATIONS LAST SEEN` (decimal units, `unlimited` when the cap is 0).
- `relay show <name>`: since v0.5.8 the key expiry carries the note of §13.6.1 and the
  `node reauthorize` hint when 30 days or fewer remain.
- `relay set <name> [--priority N] [--serves t1,t2|all] [--endpoint udp:HOST:PORT]…`
  (`relay.set`): at least one flag. Endpoints replace the list (deduplicated; host lowercased,
  trailing dot removed; IPv6 in brackets). Priority 0–2^32−1. `--serves all` or empty clears the
  list. Activation rule in §13.2.11.
- `relay disable|enable <name>` (`relay.disabled` / `relay.active`).
- `relay rotate-ticket-key [--overlap 24h]` (**new in v0.5.11**; `ca.relay-ticket-key.rotate`,
  `server/hostctl/relay.go:39-43,272-291`): stores a new relay ticket key that signs from now
  on; relays keep accepting the previous one for `--overlap` (0 to 24 h, default 24 h; 0
  refuses it from each relay's next sync), and every node gets a new map at once. Prints
  `relay ticket key rotated; relays accept the old key for <d> more` or `… relays refuse the old
  key from their next sync` (01 §8.2, 08).
- `config show`: the six deployment variables (`relay_domain` shows `(not set)`).
- `config set relay_domain <domain>` (`config.set`): lowercased, trailing dot removed;
  `Deployment.Check` must pass, and every configured relay endpoint host must remain valid under
  the new domain. Any other variable: `"<name>" can't be changed after init; only relay_domain
  can`.

### 13.6.11 DNS (new in v0.5.0; `server/hostctl/dns.go`)

Name parsing (`dnsName`, `server/hostctl/dns.go:53-78`; changed in v0.5.1): the input is
lowercased. A name written with a trailing dot, or already under `mesh_domain`, is taken as
given (minus the dot). Otherwise a single label (`grafana`) or a name whose last label is an
existing tranche's name (`nas.core`) is relative: `.<mesh_domain>` is appended. Anything else
(`ad.daum.net`) is an outside name, taken as given (§13.2.16). (v0.5.0 appended the mesh domain
to every name not under it.) A target is an IP literal or a node name; `0.0.0.0` and `::` block
the name.

- `dns list [-json]`: `NAME TARGETS TRANCHES UPDATED COMMENT`; targets as `<node> (<mesh_ip4>)`
  or the address; tranches `all` or names. `-json`: an array of `{name, nodes (names), addrs,
  tranches (names, omitted for all), comment, created_by, created_at, updated_by, updated_at}`.
- `dns get <name> [-json]`: the same fields, one per line.
- `dns set <name> <targets>[,...] [-comment TEXT] [-tranches t1,t2|all]` (`dns.set`):
  creates the record or replaces its targets; an omitted `-comment` or `-tranches` keeps the
  record's value.
- `dns add|remove <name> <targets>...` (`dns.add` / `dns.remove`): remove refuses a target the
  record doesn't have and refuses to remove the last one (use `dns delete`).
- `dns comment <name> <text...>` (`dns.comment`): empty text clears it.
- `dns delete <name>` (`dns.delete`).
- `dns preview <node>`: the operator-defined records that node's map carries, with their
  answers as that node gets them, and where its other names go.
- `dns upstream`: shows the list, `(default)` or `(set)`, comment and who/when; `dns upstream
  set <ip[:port]>[,...] [-comment TEXT]` (port 53 when omitted), `dns upstream default` (deletes
  the row), `dns upstream off` (all `dns.upstream`).

---

## 13.7 KEK and keys at rest (normative (data-compat))

Source: `server/ca/kek.go`, `server/ca/ca.go:85-129`.

- KEK file: 32 random bytes as 64 lowercase hex characters followed by `\n`; created with
  `O_EXCL` and mode 0400 (never overwritten). On load, surrounding whitespace is trimmed and the
  hex must decode to exactly 32 bytes.
- Cipher: AES-256-GCM, 12-byte random nonce. `Seal(name, pt)` = `nonce || ciphertext || tag`
  with associated data `"subspace-key:" + name`. For a key row, `name` is the key's `id`, so a
  sealed blob cannot be moved to another row. For `SSBK1` backups (up to v0.5.7), `name` is
  `backup`; `SSBK2` backups (v0.5.8) use the same cipher with the associated data of §13.3.4.
- Sealed plaintext: ECDSA keys (root, intermediates) as PKCS#8 DER; Ed25519 keys (SSH CAs,
  coordinator identity, route-assertion, relay-ticket) as the 32-byte seed.
- The KEK is never written to the store or to backups. Escrow (e.g. a secrets manager) is the
  operator's job, outside the binary.
- The root key is unsealed only while signing an intermediate or the coordinator's mesh TLS
  certificate (§13.8); other keys are unsealed at startup and held in memory.
- The mesh TLS private key is never sealed or stored; it exists only in memory.
- Since v0.5.8 `hyperspace serve` refuses to start on a KEK file that is not mode 0400 and owned
  by the user it runs as (§13.5 step 0).

A coordinator that opens an existing store or backup MUST use exactly this format; a fresh
coordinator MAY protect keys differently.

---

## 13.8 TLS and ACME serving (normative for the externally visible parts)

Source: `server/cmd/hyperspace/main.go:348-447`, `server/cmd/hyperspace/listen.go`,
`server/coord/meshtls.go`, `core/acme/*.go`.
TLS requirements toward nodes (client-certificate verification, 409 identity rules, SNI) are in
01 and 03.

- One HTTPS listener (default `:443`) serves the web UI and the node API. **TLS 1.3 only since
  v0.5.8** (`MinVersion` TLS 1.3, `server/cmd/hyperspace/listen.go:52-57`; v0.5.0–v0.5.7
  accepted TLS 1.2): a client, relay or zeropoint that can't negotiate TLS 1.3 can no longer
  reach the coordinator. ALPN `h2`, `http/1.1` (plus `acme-tls/1` when ACME is used). Client
  certificates are requested and verified per 01 (`c.TLSClientAuth`). HTTP server limits
  (`server/cmd/hyperspace/listen.go:19-42`): header read 10 s, idle 2 min, and since v0.5.8
  headers ≤ 64 KiB and at most 32 concurrent streams per HTTP/2 connection. There is no
  whole-request read or write timeout (a sync is a long-poll); request bodies have their own
  deadline where they are read (02, 03).
- **Connection pools (v0.5.8; three pools from v0.5.11; `server/ratelimit/conn.go:14-43,188-249,273-328,374-400`,
  `server/cmd/hyperspace/listen.go:58-124`, flags `server/cmd/hyperspace/main.go:264-267`).**
  Each listener wraps its TCP listener (not the TLS one) in `ratelimit.Listener`, and the HTTP
  server's `ConnState` hook classifies each connection at its first request:
  - *pending* (accepted, no request yet): at most a quarter of `-max-anon-conns` (at least 16)
    and `-max-anon-conns-per-client` per client; closed 15 s after accept; a newcomer displaces
    the oldest pending connection;
  - *node* (the TLS handshake ended with a client certificate, which the TLS configuration
    verifies or refuses, 01 §5.1): at most `-max-conns` (default 1024) and
    `-max-conns-per-client` (64); never displaced or expired by the pool (the server's 2-minute
    idle timeout applies); one that doesn't fit is served as anonymous and counted as
    `node_pool_full`;
  - *anonymous* (everything else): at most `-max-anon-conns` (1024) and
    `-max-anon-conns-per-client` (8); closed after 15 s idle, at the first idle moment past
    60 s, and at 5 min regardless; a newcomer displaces the anonymous connection idle longest
    (the oldest active one past 60 s if none is idle), within the client's own connections when
    the per-client limit is the one reached.
  Per-client limits count an IPv4 address or an IPv6 /64, with twice as many for a /56 and four
  times for a /48 or an IPv4 /24. A connection is refused (closed) only when a limit has no
  victim. Until v0.5.10 there was one pool (1024 per listener, 64 per client, scaled the same
  way) and a connection over a limit was closed on accept. The port-80 listener has the same
  pools. Once a minute while a pool was full the server logs `connection pool full` with the
  counts. Accepted connections get TCP keep-alive after 60 s of silence. Lines net/http logs
  about clients are written with control characters escaped.
- **Mesh TLS certificate (new in v0.3.x, normative):** a ClientHello with SNI
  `hyperspace.<mesh_domain>` (case-insensitive) gets the coordinator's mesh certificate; every
  other SNI gets the `control_host` certificate below (`WithMeshCertificate` wraps the ACME or
  static certificate selection; an ACME challenge hello is unaffected). Profile (01): issued
  directly by the root for the single DNS name `hyperspace.<mesh_domain>`, subject
  `CN=hyperspace.<mesh_domain>, O=subspace`, EKU serverAuth, KeyUsage digitalSignature, validity
  `now − 5 min` to `min(now + 30 days, root NotAfter)`, fresh ECDSA P-256 key held only in memory
  (`server/ca/ca.go:473-507`, `server/coord/meshtls.go:19-54`). `hyperspace serve` issues one
  before listening (startup fails if the root can't be unsealed or signing fails); the hourly
  maintenance job issues a new one when ≤ 10 days (a third of the lifetime) remain. Each issue
  unseals the root briefly, writes nothing to the store (no audit row) and logs
  `issued mesh TLS certificate`. Every restart therefore changes the mesh certificate and key;
  nodes don't pin it, only the root.
- **`-node-api-mesh-only`** (default false): wraps the whole handler so that requests to
  `/api/v1/node/*` and `/api/v1/relay/sync` not made under the mesh SNI get 421 (03 §2.1). Logs
  `node API: mesh TLS name only` at startup.
- Certificate for `control_host`: either a static pair (`-tls-cert`/`-tls-key`), or obtained
  from an ACME CA (default: Let's Encrypt production directory) for the single name
  `control_host`:
  - Challenge preference: **TLS-ALPN-01** on the HTTPS listener first; **HTTP-01** as a
    fallback on the HTTP listener, both offered to the CA. A ClientHello whose ALPN list is
    exactly `["acme-tls/1"]` gets the challenge certificate.
  - Certificate key: ECDSA P-256. Stored as `<data>/acme/<control_host lowercased>.pem` (private
    key PEM then chain PEM, 0600); ACME account key `<data>/acme/acme-account.key` (PKCS#8 PEM).
    A stored certificate is reused if it covers the name and is not yet due for renewal.
  - Renewal: 30 days before `NotAfter`, but (v0.5.8) never earlier than when a third of the
    certificate's lifetime remains: `NotAfter − min(30 days, (NotAfter − NotBefore)/3)`
    (`core/acme/manager.go:280-283`). The manager re-checks at the renewal time but at least
    every 12 h (and at least 1 min apart); failures retry with backoff 1 min doubling to 1 h.
  - Since v0.5.8 a TLS-ALPN-01 hello whose server name is not a DNS host name is refused before
    any lookup, and the name is quoted in the error (`core/acme/solver.go:95-104`).
  - Until a certificate exists, TLS handshakes for normal clients fail (`acme: no certificate
    yet for …`).
- HTTP listener (default `:80`, only in ACME mode; `-http-listen ""` disables): serves
  `/.well-known/acme-challenge/` for HTTP-01 and answers every other request with **301** to
  `https://<control_host><request URI>`. Since v0.5.8: header read 5 s, request read 10 s,
  response write 10 s, idle 30 s, headers ≤ 16 KiB, and the same connection limits as the HTTPS
  listener (`server/cmd/hyperspace/listen.go:44-50`).
- `-dev`: plain HTTP on loopback, no TLS; the node API routes exist but every node call fails
  with 401 `node certificate required` (no TLS, so no client certificate); no mesh TLS
  certificate is issued at startup (the maintenance job still issues one, unused).

---

## 13.9 Background jobs (informative except where noted)

| Job | Where | Schedule | Effect |
|---|---|---|---|
| Intermediate rotation | `coord.RunMaintenance` (`server/coord/coord.go:349-402`) | At start, then hourly | For every tranche (relay included) whose newest intermediate expires within 30 days, or that has none: sign a new 90-day intermediate (capped at root expiry; new intermediates exclude all IP SANs, 01) and insert it (`ca.rotate`, actor `hyperspace:maintenance`). **Normative:** nodes' 7-day leaf certificates are capped at the intermediate's expiry, so a coordinator MUST rotate well before expiry. |
| Mesh TLS renewal | `coord.RunMaintenance` → `EnsureMeshTLS` | At start, then hourly | Issue a new mesh TLS certificate when none exists or ≤ 10 days remain (§13.8). Failure is logged (`mesh TLS certificate renewal failed`) and retried next hour. **Normative in effect:** enrolled v0.3.x nodes and relays can reach the node API only while a valid mesh certificate is served. |
| ACME renewal | §13.8 | | |
| Expiry instants | `coord.RunExpiries` (`server/coord/coord.go:404-438`, `core/policy/policy.go:158-184`) | at each instant; re-armed on every watched commit and at least hourly | **New in v0.5.6.** At the first instant after now at which a pinhole's `expires_at`, an active route's `review_at` or an active node's `key_expires_at` passes, the live-state counter is raised (so every map version changes and every node long-poll wakes) and gate and relay long-polls are woken; logs `a pinhole, route review date or node key expired; sending new maps`. **Normative in effect:** a coordinator MUST send new maps (and gate and relay configurations) when such a deadline passes; up to v0.5.5 peers kept the grants of their last map until an unrelated change or the 24 h lease. |
| Session and link pruning | `auth.RunMaintenance` (`server/auth/maintain.go`) | At start, then hourly | **New in v0.5.8.** Delete sessions past `expires_at` (and classical sessions once the cutoff has passed) and registration links that are used or expired, at most 500 rows per commit (`auth.prune`, actor `hyperspace:maintenance`). These tables are unwatched: no map changes. |
| Relay usage persistence | on each relay sync (`server/coord/relay.go:178-202`) | | Persist the report when it is the relay's first report since this process started, or ≥ 1 h since the last write, or its `day` or `cap_reached` changed and (since v0.5.6) ≥ 1 min since the last write (`relay.usage`). Since v0.5.8 `relayusage` is unwatched, so the write raises no map version and wakes no long-poll (it did in v0.5.0–v0.5.7). |
| Long-poll wake-ups | node sync, relay sync, gate config | | Wake on every store commit that changes a watched table (§13.3.1), every change in live node state that maps carry (04, 08) and every expiry instant (above). |
| Journal rotation | on commit | when `journal` ≥ 16 MiB | §13.3.3. |
| Backups | systemd timer `hyperspace-backup.timer` (12 §12.6.3) | daily (`OnCalendar=daily`, random delay up to 1 h, `Persistent=true`) | Not in-process. |
| Local backup pruning | `hyperspace backup` | each run | §13.3.4 (v0.5.8). |
| Alerts | none in the binary | | Account-level alerting (e.g. on host access, KEK reads, backup reads) is deployment tooling (`deploy/aws/hyperspace.yaml`), not part of `hyperspace`. |

Expired pinholes, routes past review and nodes past `key_expires_at` remain in the store and
are treated as inactive whenever they are read; expired sessions and spent registration links
are deleted hourly (v0.5.8). **Interop note:** up to v0.5.5 nothing woke long-polls when a
pinhole, route review date or node key expired, so peers kept the grants of their last map
until the next unrelated commit or live-state change (or the 24 h lease). The expiry of entries
in `revoked_certs`, `node_certs`, `service_certs` and `retiredcerts` still raises no map
version: they drop out of `revoked_serials` in maps built after that instant (the coordinator's
cached view is rebuilt then, `server/coord/mesh.go:67-83`), which nodes receive with their next
map.

**Informative deployment notes (upstream `deploy/aws/`, `docs/deploy-aws.md`; none of this is
part of the `hyperspace` binary or of this contract).** Since v0.5.8 upstream's own deployment
reaches the coordinator host's shell over mesh SSH (`subspace ssh ec2-user@coordinator`, with a
security-key touch) instead of Systems Manager, with EC2 Instance Connect as the break-glass
path; release signing runs under an MFA-gated role (v0.5.7; from the command line with a
hardware key since v0.5.9; 10); and the installed `hyperspace.service` is ordered after
`time-sync.target` (v0.5.9; 12 §12.6.3).

**In-memory state (informative; all lost on restart):**

| State | Bounds (v0.5.11) | Where |
|---|---|---|
| Pending enrollments | 10-minute TTL; from v0.5.11 ≤ 10 waiting per IPv4 address or IPv6 /64, ≤ 40 per IPv4 /24 or IPv6 /48 and ≤ 1000 in total, the oldest waiting one dropped only once 2 minutes old, else 503; one per identity key; approved ones kept (marked collected) until pruned, to answer a repeated approval (02 §3.4–§3.5, §5.2) | `server/coord/enroll.go:34-50,235-335` |
| WebAuthn ceremonies | bounds changed in v0.5.8: ≤ 10 000 started without a session, ≤ 16 per client address, ≤ 64 per /24 or /48, ≤ 8 per signed-in user (02) | `server/auth/ceremony.go:31-42` |
| Pending SSH touch approvals | 3-minute TTL; ≤ 16 per calling node, the oldest dropped (09) | `server/coord/ssh.go:30-43,282-301` |
| SSH touch windows | **new in v0.5.9**; from v0.5.11 keyed by the hash of a random `window_token` handed to the touching caller, for (source node, target node, login), ending 10 min after the touch (no sliding; until v0.5.10 10 min after the last certificate, at most 1 h), ≤ 16 open per source node (09) | `server/coord/ssh.go:35-44,63-171` |
| Rate-limit buckets | per node: renew, host cert, service cert, SSH cert and (since v0.5.2–v0.5.8) sync, map builds, report changes, relay sync, gate config, release and release file, and (v0.5.11) changes of session token or client version; per owner (v0.5.11): report changes of all the owner's nodes; per address and network: enroll start (tiered from v0.5.11, 02 §3.6) (≤ 20 000 keys each, 03 §3.1); web: ceremony starts per address and network (≤ 50 000 keys), changes and asks per user (≤ 100 000 keys each; 02 §7.6); LRU eviction | `server/coord/limits.go:20-76`, `server/web/web.go:65-85,162-165` |
| Live node state | endpoints, public address, ports, observations, NAT, mapped, last seen, version, datapath, session token (`instance`, v0.5.8); `ssh_host_legacy` is no longer kept (v0.5.11). Changes wake waiting syncs once per 500 ms (v0.5.11) | `server/coord/coord.go:124-144,192-194` |
| Last report and last sent map per node | for syncs that name their report by hash and for not re-sending unchanged maps (03; v0.5.7–v0.5.8) | `server/coord/coord.go:600-621`, `server/coord/limits.go:107-144` |
| Problems raised (`UNHEALTHY`) | by kind; kept until restart (§13.6.1; v0.5.8) | `server/coord/coord.go:209-244` |
| Mesh TLS certificate and key | one; re-issued at start | `server/coord/meshtls.go` |
| Journal cache | newest 2048 journal entries | `server/store/journal.go:256-279` |

After a restart every rate limit is reset, every pending enrollment, touch approval and touch
window is forgotten (polls get 410), and live node state starts empty. Since v0.5.8 a
coordinator holds back maps for nodes that already hold one (`known_version` ≠ 0) during its
first 5 s (`DefaultStartHold`, `server/coord/coord.go:184-187`, `server/coord/nodeapi.go:246-253`),
so that each gets one map built after the others have reported (03).

**Map versions across restarts (since v0.2.1):** the network-map version is
`store watch seq + live-state counter` (`server/coord/coord.go:633-640`; §13.3.1). Since v0.2.1
the live-state counter starts at the process start time in Unix
milliseconds (`server/coord/coord.go:202-208`) instead of 0, and the long poll answers whenever the
current version differs from the version the node is up to date with
(`server/coord/nodeapi.go:281-283`), so nodes holding a
pre-restart map get the current one at once.
**Interop note:** a v0.2.0 coordinator stalled such nodes until the version caught up or their
24 h lease expired. A replacement coordinator MUST answer on any version difference and SHOULD
keep versions increasing across restarts. See 03 §5.5.

---

## 13.10 Address and subnet allocation (normative in effect)

- **Tranche subnet** (`db.FreeSubnet4`, `server/db/db.go:998-1034`): without `-subnet`, the first /16 inside
  the mesh IPv4 prefix (scanning upward from its base address in /16 steps) that overlaps no
  existing tranche's `subnet4`. Fails if the mesh prefix is smaller than /16. An explicit subnet
  must be a canonical IPv4 prefix inside `mesh_cidr` that overlaps no other tranche.
- **Node IPv4** (`coord.AllocIP4`, `server/coord/coord.go:473-516`; changed in v0.3.x, upstream
  finding #23): round robin over the tranche's host addresses, so that a deleted or demoted
  node's address — which peers may still hold flows or rules for — is not handed to the next
  node:
  1. `p` = the tranche's `subnet4` (masked); a prefix longer than /30 → `tranche "<t>" has no
     host addresses`. Host addresses are those in `p` other than the network address and the
     broadcast (last) address.
  2. Start from the tranche's `last_ip4`. If it is absent (rows from v0.2.x), start from the
     highest host address of `p` currently used as any node's `mesh_ip4`. If the start is not a
     host address of `p` (or nothing is used), start from the network address.
  3. Step to the next address, wrapping from the broadcast address to network + 1, at most once
     around all host addresses; take the first one that is not any node's `mesh_ip4` (all
     tranches). None → `tranche "<t>" has no free addresses`.
  4. Store the chosen address as the tranche's `last_ip4` in the same transaction.

  Example: in `10.96.0.0/16`, nodes at `.0.1` and `.0.2` (cursor `.0.2`); `.0.2` is deleted; the
  next node gets `10.96.0.3`, not `.0.2` (`server/coord/limits_test.go:302-329`). Used at enrollment
  approval and by `node demote`. The relay tranche has no addresses. (v0.2.x always took the
  lowest free address, reusing freed addresses at once.)
- **IPv6**: not allocated in v0.5.12 (`mesh_ip6` stays empty; `subnet6` is never set).

---

## 13.11 Host `.env` (normative for a drop-in coordinator host)

Source: `core/dotenv/dotenv.go`, `server/hostenv/hostenv.go`, `server/db/init.go:42-73`.

Path: `-env`, default `/etc/hyperspace/.env`. A missing file means all defaults. Since v0.5.8
`hyperspace serve` refuses to start on a `.env` that group or others may write, or that belongs
to neither root nor the user it runs as (§13.5 step 0).

Syntax (no shell semantics):
- Lines are split on `\n`; a trailing `\r` is dropped; each line is trimmed. Empty lines and
  lines whose first non-blank character is `#` are skipped (no inline comments).
- Otherwise `KEY=VALUE`, split at the first `=`; key and value are trimmed. Keys match
  `[A-Z_][A-Z0-9_]*`. One pair of matching surrounding `"` or `'` is removed from the value;
  nothing else is interpreted (no escapes, no expansion, no `export`).
- Errors (with line number): no `=`, invalid key, duplicate key, a line over 4096 bytes.

| Variable | Default | Meaning |
|---|---|---|
| `HYPERSPACE_CLASSICAL_AUTH_SUNSET` | `2027-06-30` | Last UTC day on which classical (ES256/EdDSA) credentials may sign in. Must be a valid `YYYY-MM-DD` date that round-trips exactly; otherwise the coordinator refuses to start. Cutoff = 00:00:00 UTC on the following day. |
| `HYPERSPACE_KEK_FILE` | `/etc/hyperspace/kek` | KEK path; empty value is an error. |

Unknown variables are reported (warning) and ignored. The values are read at startup only.
On each start, if the sunset differs from `hoststate.classical_auth_sunset`, the new value is
written (commit `host.env`), leaving an audit record of the change. These settings cannot be
changed through any host command or the web UI.

---

## 13.12 Docs vs code (v0.5.12)

- Note: docs/spec.md §3 lists `user delete` (blocked while nodes exist), groups and
  `user key list|revoke`; v0.5.12 has none of these commands (§13.6).
- Note: docs/spec.md §3 says the credential `pq` flag is derived from `cose_alg`; v0.5.12 accepts
  no PQ algorithm, so every credential and session is classical.
- Note: docs/spec.md §0 says `.env` is re-read on SIGHUP; v0.5.12 reads it only at startup.
- Note: docs/spec.md §3d says intermediates rotate "about 30 days before expiry"; v0.5.12 checks
  hourly and rotates when under 30 days remain.
- Note: docs/spec.md §3 data model lists `last_seen` and node `datapath` updates on check-in;
  v0.5.12 keeps last-seen and check-in values in memory only. (`restrict_scope`, ignored up to
  v0.5.7, is enforced since v0.5.8.)
- Note: docs/spec.md §3a/§5 says mutating admin commands need step-up; v0.5.12 host commands
  don't.
- Note: docs/spec.md §3 (storage) says "the newest 16 rotated files are kept" and that older
  stores move their audit rows to `journal.000000`; v0.5.12 also moves SSH-log rows there, and
  `journal.000000` counts as a rotated file, so it is deleted once 16 newer segments exist.
- Note: docs/spec.md §3 (storage) says backup = snapshot + "the newest 64 MiB of the journal";
  v0.5.12 includes whole files only (the current file always, then rotated files while the total
  stays ≤ 64 MiB).

## 13.13 Open questions

- `credential.status = retired` and `flagged` have no clearing or retirement path in v0.5.12; a
  replacement may add one without affecting interop.
- `scripts/release.sh` takes the version as its argument, defaulting to `git describe --tags
  --always --dirty` (`scripts/release.sh:33`); v0.5.8, v0.5.9, v0.5.10 and v0.5.11 are tagged upstream
  (v0.5.0–v0.5.7 were not). The version
  string is expected to look like `v0.5.12`; the coordinator refuses or blanks malformed
  versions reported by nodes (02 §3.4, 03 §5.3) but otherwise enforces no format beyond what 10
  describes.
- `node delete` keeps the node's certificates revoked (§13.2.15, new in v0.4.0); docs/spec.md
  doesn't mention it.
- The journal is not fsynced per commit; its durability rests on the log until the next
  snapshot. A replacement that keeps the audit trail elsewhere needs an equivalent guarantee
  (the audit trail is normative per spec §3), but the exact mechanism is not.
