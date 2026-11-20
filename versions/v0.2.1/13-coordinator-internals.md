<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 13. Coordinator internals

Release: **v0.2.1** (source commit 0193685). Paths in citations are relative to the
source root. Copyright (c) 2026, Mirae Research.

This document describes what a from-scratch coordinator (`hyperspace` replacement) must
reproduce *behind* its network interfaces: the data model and its rules, store semantics that
show up externally, initialization and migrations, host settings, the admin command surface,
TLS/ACME serving, key encryption at rest, background jobs and address allocation. The wire
protocols are in 02–11; the PKI profiles in 01; policy and network maps in 04.

## 13.0 Normative scope

| Label | Meaning |
|---|---|
| **Normative** | A coordinator MUST behave this way for v0.2.1 clients, relays and zeropoint to work and for the mesh to keep its security properties (e.g. validation rules, tranche ceilings, relay tranche shape, key lifetimes nodes rely on). |
| **Normative (data-compat)** | Required only for a coordinator that must open an existing v0.2.0/v0.2.1 store directory or restore a v0.2.0/v0.2.1 backup (same root CA and coordinator identity, so nodes need not re-enroll). |
| **Informative** | How v0.2.1 is built; a replacement MAY differ. |

A coordinator that is initialized fresh does not need the store or backup formats, but it
does need every validation and cross-row rule in §13.2, because clients and relays assume
them (e.g. relays never appear as peers; node names are unique mesh-wide; a node's keys never
change).

---

## 13.1 Deployment configuration (normative)

Source: `core/validate/validate.go`, `server/db/db.go:93-149`.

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
problem; `core/validate/validate.go:87-137,161-188`):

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

Immutability (`db.go:136-148`): once written, every field except `relay_domain` is fixed.
`hyperspace config set relay_domain` is the only change path (§13.6.10).

> Note: docs/spec.md §0 describes `config set` for the other variables and a dual-RP-ID window.
> v0.2.1 refuses any change except `relay_domain`.

---

## 13.2 Data model (normative)

Source: `core/model/model.go`, `server/db/db.go`, `server/ca/ca.go:64-74`,
`server/store/schema.go:389-416`.

All rows are stored as Go `encoding/json` of the types below; unknown fields in stored rows
are ignored on load (`json.Unmarshal`). Times are `time.Time` (RFC 3339 with nanoseconds,
UTC as written by the store clock). `[]byte` is standard base64. `netip.Prefix`/`netip.Addr`
are text forms; an `omitzero` address or prefix is omitted when invalid/zero.

### 13.2.1 Identifiers and name rules

- **Row ids** (`db.NewID`, `db.go:112-119`): 16 random bytes, base32 standard alphabet, no
  padding, lowercased: 26 characters `[a-z2-7]`. Fixed ids: `deployment` (config), `host`
  (hoststate), `policy` (policy). Relay and relay-usage rows use the node id. Registration links
  use the hex SHA-256 of their token. Audit rows use the sequence number formatted `%020d`.
  Store ids must be non-empty and contain no `NUL` or `/` (`store/schema.go:Put`).
- **Label** (`validate.Label`): 1–63 bytes of `a-z`, `0-9`, `-`, no leading or trailing `-`,
  and not reserved. Used for node, tranche, route host and group names (and relay names in
  `relay enroll`).
- **Reserved labels**: `www`, `api`, `relay`, `_acme-challenge`, `_zp`, `hyperspace`,
  `subspace`, `zeropoint`, `localhost` (case-insensitive). Only the built-in relay tranche may
  be named `relay` (its validation skips `Label`).
- **Domain** (`validate.Domain`): 1–253 characters, at least two labels separated by `.`, each
  label either a valid Label or a reserved one. No trailing dot.
- **Username** (`model.go:75-89`): 1–32 bytes, first `a-z`, rest `a-z0-9-._`. Usernames are also
  SSH principals.

### 13.2.2 Tables

| Table | Row type | Id | Unique keys | Foreign keys (all ON DELETE RESTRICT) | Notes |
|---|---|---|---|---|---|
| `config` | ConfigRow | `deployment` | | | §13.1 |
| `hoststate` | HostStateRow | `host` | | | §13.11 |
| `tranche` | Tranche | NewID | `name` | | |
| `user` | User | NewID | `username` | `enroll_tranches` → tranche | |
| `credential` | Credential | NewID | `rp_id + " " + base64url-raw(credential_id)` | `user_id` → user | |
| `session` | Session | hex SHA-256 of the session token | | `user_id` → user, `credential_id` → credential | |
| `group` | Group | NewID | `name` | `members` → user | |
| `node` | Node | NewID | `name`, `mesh_ip4` (when valid), `mesh_ip6` (when valid), `wg_pubkey` | `owner_user_id` → user, `tranche_id` → tranche | |
| `pinhole` | Pinhole | NewID | | from_node, from_tranche, to_node, created_by | |
| `route` | Route | NewID | `host` | gate_node, gate_tranche, target_node, created_by, allowed_users, allowed_groups | |
| `reglink` | RegistrationLink | hex SHA-256 of token | | `user_id` → user | audit redacted |
| `key` | ca.Key | NewID | | `tranche_id` → tranche | immutable; audit redacted |
| `policy` | PolicyRow | `policy` | | every user/group/node/tranche id the rules name | |
| `sshlog` | SSHLogRow | request id | | none | append-only |
| `relay` | Relay | node id | | `node_id` → node, `serves` → tranche | |
| `relayusage` | RelayUsageRow | node id | | none | |
| `audit` | AuditEntry | `%020d` seq | | | append-only, written only by the store |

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

Cross-row (`checkUser`, `db.go:410-431`): the service user `svc-relay` must have roles exactly
`["member"]`; a tranche in `enroll_tranches` must be the relay tranche if and only if the user is
`svc-relay`.

Transitions: `active` ⇄ `suspended` (host `user suspend`/`user resume`). There is no delete.
A suspended user's nodes are inactive (§13.2.8), and the user cannot get a registration link.

`svc-relay` (`db.RelayServiceUser`): created on demand when an admin approves the first relay
enrollment (`coord/relay.go:93-111`), with display name `relay service user (no sign-in)`,
`["member"]`, `enroll_tranches` = [relay tranche]. It can never hold credentials or
registration links (`db.go:192-195, 284-287`).

### 13.2.4 `credential`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `user_id` | string | Required. |
| `rp_id` | string | A Domain, or exactly `localhost` (dev mode). |
| `credential_id` | bytes | 1–1023 bytes. |
| `cose_alg` | int | `-7` (ES256) or `-8` (EdDSA); no PQ algorithm is accepted in v0.2.1 (`IsPQAlg` is always false). |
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
deleted in the same commit). `retired` exists in the schema but v0.2.1 never sets it: the
classical-auth sunset is enforced at sign-in time instead (§13.11). There is no command to clear
`flagged` in v0.2.1.

### 13.2.5 `session`

| Field | Type | Rules |
|---|---|---|
| `id` | string | Hex SHA-256 of the cookie token (the token itself is never stored). |
| `user_id`, `credential_id` | string | The credential must belong to the user. |
| `auth_class` | `classical` \| `pq` | Must equal the credential's class. |
| `issued_at`, `expires_at` | time | `expires_at` > `issued_at`. Lifetime 12 h, cut to the classical-auth cutoff for classical sessions (`server/auth/auth.go:430-437`). |

Sessions are deleted on logout and on key removal; expired sessions are not purged (they are
rejected when used).

### 13.2.6 `group`

`id`, `name` (Label, unique), `members` (user ids, no duplicates). v0.2.1 has no command that
creates or edits groups; groups can only exist in a store written by other tooling.

### 13.2.7 `tranche`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `name` | string | Label (relay tranche: exactly `relay`); unique; immutable. |
| `level` | int | 0–1000; 0 = most trusted; immutable. |
| `exposed` | bool | Forced true for gate tranches at creation. |
| `routable` | bool | Never true at level 0. |
| `gate` | bool, omitempty | Gate ⇒ exposed and not routable; immutable. |
| `relay` | bool, omitempty | The built-in relay tranche; immutable. |
| `description` | string, omitempty | |
| `subnet4` | prefix (always serialized; `""` when invalid) | Non-relay: canonical IPv4 prefix inside `mesh_cidr`, not overlapping another tranche's. Relay: must be invalid (empty). Immutable. |
| `subnet6` | prefix, omitzero | Optional canonical IPv6 prefix inside `mesh_cidr`, non-overlapping. Immutable. v0.2.1 never sets it. |
| `created_at` | time | |

Relay tranche shape (`model.go:282-293`): name `relay`, `exposed:true`, `routable:false`,
`gate:false`, no subnets; created with level 1000 (`coord.RelayTrancheLevel`) and description
`built-in: relays (docs/relay.md)`. One per mesh (enforced by the unique name).

Obsolete field: rows written before relays existed may carry `may_relay_for`; it is ignored on
load and dropped on the next write (`model.go:276-278`).

There is no tranche delete or edit in v0.2.1.

### 13.2.8 `node`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `owner_user_id` | string | Required. |
| `tranche_id` | string | Required. |
| `name` | string | Label; unique mesh-wide. |
| `mesh_ip4` | addr, omitzero | Non-relay: a host address inside the tranche's `subnet4`, not the network address; unique. Relay: absent. |
| `mesh_ip6` | addr, omitzero | Optional, inside `subnet6`; unique. Never assigned in v0.2.1. |
| `os`, `arch`, `client_version` | string, omitempty | As reported at enrollment (not updated afterwards; live values are kept in memory). |
| `datapath` | `""` \| `kernel` \| `userspace`, omitempty | Relays (which report `relay`) are stored with `""`. |
| `wg_pubkey` | bytes | Exactly 32 bytes; unique; immutable. |
| `mlkem_static_pubkey` | bytes | Exactly 1184 bytes (ML-KEM-768); immutable. |
| `node_cert_serial` | string, omitempty | Lowercase hex (`big.Int.Text(16)`) serial of the last issued node certificate. |
| `restrict_scope` | string, omitempty | Reserved; no effect in v0.2.1. |
| `key_expires_at` | time | Required. Enrollment time + 90 days (exposed tranche) or + 180 days (`coord/netmap.go:237-242`). Never extended; the node must re-enroll. |
| `last_seen` | time, omitzero | Not written by v0.2.1 (last-seen is kept in memory). |
| `status` | `active` \| `disabled` \| `quarantined` | |
| `created_at` | time | |
| `enroll_credential_id` | string, omitempty | Key that approved enrollment; immutable once set. Plain id, not a foreign key. |
| `last_credential_id`, `last_credential_at` | string / time, omitempty / omitzero | Latest key approval (enrollment, touch-approved SSH). |

Cross-row (`checkNode`, `db.go:517-573`):
- Relay-tranche nodes have no mesh address; other nodes need a valid one as above.
- A node is in the relay tranche if and only if its owner is `svc-relay`.
- When the owner changes (or on insert), the owner's `enroll_tranches` must contain the node's
  tranche. (So `node transfer` requires the new owner to be allowed in that tranche.)
- Keys (`wg_pubkey`, `mlkem_static_pubkey`) never change; new keys mean a new node.
- Tranche change is allowed only toward a strictly higher level (less trusted), never into or
  out of the relay tranche, never into a gate tranche.

**Active** (`core/policy/policy.go:125-131`): `status == active` AND now < `key_expires_at` AND
the owner exists and is `active`. Only active nodes appear in network maps, get certificates
renewed, and may call the relay and gate APIs (04).

Transitions: `active` ⇄ `quarantined` (`node quarantine` / `node release`), `active` ⇄
`disabled` (`node disable` / `node enable`); any status can be set from any other by these
commands. `node delete` removes the row (blocked while a pinhole, route or policy rule refers to
it).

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

Cross-row (`checkPinhole`, `db.go:575-611`): neither end in the relay tranche; source not in a
gate tranche; source tranche level must be **greater** than the destination's (a pinhole is only
for opening "uphill"; downhill is already allowed). Expired pinholes stay in the store and are
ignored by policy evaluation (04).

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
| `methods` | array, omitempty | |
| `body_limit` | int64, omitempty | ≥ 0. |
| `rate`, `jail`, `geo` | string, omitempty | Not validated by the coordinator; passed to zeropoint (11). |
| `deny_anonymizers` | bool, omitempty | |
| `review_at` | time | 0 < `review_at − max(created_at, renewed_at)` ≤ 180 days; must be in the future when an active route's review date or status changes. |
| `created_by` | user id | |
| `created_at`, `renewed_at` (omitzero) | time | |
| `status` | `active` \| `disabled` | |

A route is served only while `status == active`, now < `review_at`, and the target node is
active (`coord/gate.go:73-88`).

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
(`coord/enroll.go:253-255`). Becomes `active` automatically when one `relay set` call gives it
both `--priority` and endpoints while it is still in that fresh state (disabled, no endpoints);
endpoints set without `--priority` end the fresh state and leave it disabled
(`server/hostctl/relay.go:222-247`). Later `relay disable` /
`relay enable` toggle it (enable needs endpoints).

RelayUsageRow (id = node id): `node_id`, `report` (the relay's last `RelaySyncRequest`, 08),
`at` (time). No foreign keys.

### 13.2.12 `reglink`

`id` (hex SHA-256 of the token), `user_id`, `created_at`, `expires_at` (must be after
`created_at`), `used_at` (omitzero). Once written, only `used_at` may be set, once. The token is
32 random bytes, base64url without padding; the link is `<origin>/register/<token>`
(`server/auth/auth.go:81-92, 143-167`). Lifetime default 1 h, at most 7 days. Audit rows show
only `{user_id, expires_at, used}`.

### 13.2.13 `key` (CA and signing keys)

| Field | Type | Meaning |
|---|---|---|
| `id` | string | NewID; also the AEAD associated-data name (§13.7). |
| `purpose` | string | `root`, `intermediate`, `ssh-user-ca`, `ssh-host-ca`, `coordinator-identity`, `route-assertion`, `relay-ticket`. |
| `tranche_id` | string, omitempty | Required for `intermediate`, `ssh-user-ca`, `ssh-host-ca`. |
| `cert` | bytes, omitempty | DER certificate (X.509 keys). |
| `public_key` | bytes | PKIX DER SubjectPublicKeyInfo (X.509 keys) or 32-byte raw Ed25519. |
| `sealed` | bytes | KEK-sealed private key (§13.7). |
| `not_before`, `not_after` | time, omitzero | X.509 keys. |
| `created_at` | time | |

Keys are insert-only (any update is rejected); old intermediates are kept after rotation. Audit
rows show only `{purpose, tranche_id, not_after}`.

Inventory: one `root` (ECDSA P-256, 10 years), one `coordinator-identity`, one
`route-assertion`, one `relay-ticket` (Ed25519 each); per non-relay tranche one `ssh-user-ca`
and one `ssh-host-ca` (Ed25519, never rotated) and one or more `intermediate` (ECDSA P-256,
90 days, capped at the root's expiry); the relay tranche has intermediates only. Certificate
profiles are in 01. The authority signs with the first intermediate (newest first) whose
validity covers now (`ca.go:364-373`).

### 13.2.14 `policy`, `sshlog`, `hoststate`

- `policy` (one row, id `policy`): `{"id":"policy","policy":{"rules":[{from, to, ports, ssh_as?,
  require_touch?}]}}` with references in `kind:id` form (`*`, `self`, `user:<id>`,
  `group:<id>`, `node:<id>`, `tranche:<id>`). Default at init: one rule `from "*"`, `to "self"`,
  ports tcp/1-65535 and udp/1-65535 (`core/policy/policy.go:47-53`). Semantics in 04.
- `sshlog` (append-only, no foreign keys): `id`, `kind` (`user`|`host`), `node_id`,
  `target_id` (omitempty), `principals`, `key_id`, `touch` (omitempty), `issued`, `expires`
  (09).
- `hoststate` (id `host`): `classical_auth_sunset` string, the sunset value seen at the last
  start (§13.11).

---

## 13.3 Store semantics

Source: `server/store/*.go`.

### 13.3.1 Transactions and integrity (normative in effect)

Every change is one transaction with an **actor** and an **action name**. At commit the store
checks, against the merged state, for every written row: append-only tables (`sshlog`,
`audit`) can't be changed or deleted; row validation (§13.2); unique keys; foreign keys in both
directions (a referenced row can't be deleted; every reference must resolve). Any failure
rejects the whole transaction; errors are joined into one message prefixed
`store: constraint violated:`. A transaction whose writes equal the stored bytes commits
nothing and writes no audit row.

A replacement coordinator MUST enforce the same constraints; how it stores them is its own
affair.

### 13.3.2 Audit log (informative format; the existence of an audit trail is normative per spec §3)

Each commit appends one `audit` row in the same atomic record:

| JSON name | Type | Meaning |
|---|---|---|
| `seq` | uint64 | Commit sequence number. |
| `time` | time | Commit time (UTC). |
| `actor` | object | `user_id`, `credential_id`, `auth_class`, `host` (all omitempty). |
| `action` | string | e.g. `init`, `init.pki`, `tranche.add`, `tranche.relay`, `node.enroll`, `node.renew`, `node.status.quarantined`, `ca.rotate`, `relay.usage`, `ssh.cert`, `session.create`, `host.env`, `config.set`. |
| `changes` | array | `{table, id, before?, after?}`; `before`/`after` are the row JSON (redacted for `reglink` and `key`), absent for insert/delete. |

Actor conventions: host shell `{"host":"host:<user>@<hostname>"}`; maintenance job
`{"host":"hyperspace:maintenance"}`; node API `{"user_id":<owner>,"host":"node:<node id>"}`;
signed-in user `{"user_id","credential_id","auth_class"}`.

### 13.3.3 On-disk format (normative (data-compat))

Directory layout: 12 §12.5.3. The process takes an exclusive non-blocking `flock` on `lock`;
a second opener fails (`store: <dir> is in use by another process`).

Frame (both `log` records and `snapshot`; `store/wal.go:15-42`):

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic `SSR1` (ASCII). |
| 4 | 4 | Payload length, uint32 little-endian (≤ 256 MiB). |
| 8 | 4 | CRC-32C (Castagnoli) of bytes 0–7, LE. |
| 12 | 4 | CRC-32C of the payload, LE. |
| 16 | n | Payload: JSON. |

Log record payload: `{"seq":N,"time":T,"ops":[{"t":<table>,"id":<id>,"v":<row JSON>},…]}`; a
delete op has no `v`. The audit row is the last op. Records are appended and fsynced per commit.

Snapshot payload: `{"format":1,"seq":N,"time":T,"tables":{<table>:{<id>:<row JSON>}}}`, all
tables including `audit`. Written atomically (temporary `.tmp-snapshot-*`, fsync, rename, fsync
dir), then the log is replaced by an empty file. Taken every 1000 commits and when the store is
closed (if anything changed).

Open/replay: load the snapshot (it must be one whole valid frame with `format` 1, else
`store: corrupt data`); replay log records, skipping those with `seq` ≤ the snapshot's, requiring
each next `seq` to be exactly previous + 1. A final record that is incomplete, or fails its
payload CRC at the very end of the file, or trailing all-zero bytes, is a *torn tail*: it is
discarded (and logged). Damage followed by more data is corruption: the store refuses to open.
A table name the schema doesn't know (in snapshot or log) is corruption, so a v0.2.1
coordinator cannot open a store written by a version with additional tables.

### 13.3.4 Backups and restore (normative (data-compat))

`hyperspace backup [-dir DIR]` (`hostctl/commands.go:658-680`): take a consistent full snapshot
(same payload and frame as `snapshot`, without touching the log), seal it, and write
`<dir>/hyperspace-<UTC YYYYMMDDTHHMMSSZ>-seq<N>.ssbk` (mode 0600; dir default
`<data>/backups`, created 0700). Prints the path.

File format (`server/ca/kek.go:98-111`):

| Offset | Size | Content |
|---|---|---|
| 0 | 6 | ASCII `SSBK1\n` |
| 6 | 12 | AES-GCM nonce |
| 18 | rest | AES-256-GCM ciphertext + 16-byte tag of the framed snapshot, key = KEK, AAD = `subspace-key:backup` |

The KEK is never in the backup. Restore (`hyperspace restore`) requires an empty or absent
target directory, checks the frame, `format` 1 and that every table is known, writes it as
`snapshot`, then opens the store and unseals the keys to prove the KEK matches. Because the
root, intermediates and coordinator identity are restored unchanged, nodes and relays reconnect
without re-enrolling.

---

## 13.4 `hyperspace init` (normative in outcome)

Source: `server/cmd/hyperspace/main.go:107-207`, `server/db/init.go`,
`server/coord/coord.go:88-114`, `server/coord/relay.go:47-91`.

Requires `-admin` and `-mesh-cidr`. Steps, in order:

1. Build the deployment (`-rp-id` defaults to `-control-host`) and run `Deployment.Check`.
2. Load `.env` (§13.11). If the KEK file does not exist, create its directory (0700) and a new
   KEK file (§13.7). Load the KEK.
3. Open (create) the store.
4. Commit `init` (actor `host:<user>@<host>`): fail with `db: already initialized` if a config
   row exists; insert the config row; insert the first admin user (`status:"active"`,
   `roles:["admin"]`, no enroll tranches).
5. Commit `init.pki`: create and insert the root CA (name-constrained to `mesh_domain`, with
   `control_host` and `gate_domain` excluded; 01), the coordinator identity key and the
   route-assertion key; insert the default policy. Fails if a root already exists.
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

On every `hyperspace serve` (`main.go:247-292`), before serving:

1. Load `.env`; log a warning if the sunset was defaulted, for each unknown variable, and if the
   KEK file is not mode 0400 or not owned by the process uid (warnings only).
2. Load the KEK; open the store (log `seq`, snapshot seq, replay count, torn tail); refuse with
   `store is not initialized; run hyperspace init` if there is no config row.
3. Unseal the authority: every key except the root is unsealed and kept in memory; the root
   stays sealed and is unsealed only while signing an intermediate.
4. `EnsureRouteKey`: if no `route-assertion` key exists (stores from before zeropoint support),
   create one (commit `ca.route-key`).
5. `EnsureRelay` (stores from before relays): create the relay-ticket key if missing and the
   relay tranche + intermediate if missing. Idempotent.
6. Record the host settings; if the sunset changed since the last start, log a warning (with
   whether it was postponed).
7. Log the classical-auth sunset status; log CRITICAL when any admin lacks a PQ credential and
   30 days or fewer remain before the cutoff (`server/auth/sunset.go:79`). In v0.2.1 every
   credential is classical, so this fires from 30 days before the cutoff onward (also after
   it has passed) whenever an active admin exists (informative).

Other compatibility in the data model: tranche rows carrying the obsolete `may_relay_for` field
load fine and lose it on the next write; credentials without `position` sort by `created_at`.

> **Resolved (from upstream history, not the v0.2.1 source):** the v0.1.4 store defines tables
> `config hoststate tranche user credential session group node pinhole reglink key policy sshlog
> route`; v0.2.1 defines exactly those plus `relay` and `relayusage`. A v0.2.1 coordinator
> therefore opens a v0.1.4 store (and older v0.1.x stores, whose table set is a subset); the
> reverse does not hold: a v0.1.x coordinator refuses a store written by v0.2.0 or v0.2.1 (§13.3.3), so a
> downgrade requires a pre-upgrade backup. The v0.1.0 build is untagged, so its exact table set
> was inferred, not checked.

---

## 13.6 Admin command surface (host commands)

All administration in v0.2.1 is through host commands run on the coordinator host (12
§12.3.6); the web UI has no admin pages (02). Host-shell access is the trust root (spec §3d), so
host commands need no key touch. Records that need a user as creator (pinholes, routes) are
attributed to the **first admin user in id order** (`hostUserID`, `commands.go:740-749`); the
audit row names the host actor. Unless stated, each mutating command is one commit with action
name in parentheses.

### 13.6.1 `status`

Prints `store seq N`; the classical-auth sunset (`last day <date> UTC (cutoff <RFC3339>)`, `
[default]` if defaulted, then `PASSED: …` or `<n> days left`); users without a PQ credential and
whether every admin has one; a CRITICAL line when admins would be locked out; the soonest
intermediate expiry; each active route whose review is due within 30 days; and
`<u> users, <t> tranches, <n> nodes`.

### 13.6.2 Users

- `user add <username> [-admin] [-display NAME] [-ttl 1h]` (`user.add`): insert user with
  `roles` `["admin"]` or `["member"]`, then issue a registration link (separate commit) and print
  `Registration link for <u> (valid until <RFC3339>, works once):` + the link.
- `user register-link <username> [-ttl 1h]` (`user.register-link`): new link; the user must be
  active. Older unused links stay valid until they expire.
- `recover <admin-username> [-ttl 1h]`: same as `register-link` but refuses non-admins
  (break-glass).
- `user list`: table `USER ROLES STATUS KEYS MAY ENROLL INTO`; KEYS is `<active> (pq <n>)`.
- `user tranches <username> [+t|-t …]` (`user.tranches`): add/remove tranche names in
  `enroll_tranches`; prints `<u> may enroll into: <names>`.
- `user suspend|resume <username>` (`user.suspended` / `user.active`).

### 13.6.3 Tranches

- `tranche add <name> -level N [-exposed] [-routable] [-gate] [-desc TEXT] [-subnet CIDR]`
  (`tranche.add`): `-level` required (≥ 0). Generates the intermediate (constrained to
  `<name>.<mesh_domain>`, signed by the root), SSH user CA and SSH host CA, then in one commit
  inserts the tranche (`exposed` = `-exposed` or `-gate`; subnet = `-subnet` or the first free
  /16, §13.10) and the three keys. Prints `tranche <name>: level N, subnet <cidr>, zone
  <name>.<mesh_domain> (intermediate CA and SSH CAs created)`.
- `tranche list`: table `TRANCHE LEVEL SUBNET FLAGS NODES CA EXPIRES`, sorted by level; SUBNET
  `-` for the relay tranche; FLAGS from `exposed,gate,relay,routable`.

### 13.6.4 Nodes

- `node list`: table `NODE TRANCHE ADDRESS OWNER STATUS OS NAT LAST SEEN KEYS EXPIRE ENROLLED
  WITH LAST KEY`. LAST SEEN is from memory (relays: last usage report).
- `node quarantine|release|disable|enable <node>` (`node.status.<status>`).
- `node delete <node>` (`node.delete`): also deletes the node's `relay` and `relayusage` rows.
- `node rename <node> <new-name>` (`node.rename`).
- `node transfer <node> <username>` (`node.transfer`): the new owner must be allowed in the
  node's tranche.
- `node demote <node> <tranche>` (`node.demote`): set the tranche, allocate a new IPv4 address
  in it (§13.10), clear `mesh_ip6`. The store refuses non-demotions.

Renames, transfers and demotions change the node's identity (name, owner, tranche) without
reissuing its certificate. Transfers and demotions make the node non-strict, so it learns of them
from a 409 on its next strict endpoint and renews (03 §2.3). **Interop note:** a rename changes
only the name, which is not part of the identity check, so it causes **no** 409: the new FQDN
appears at once in the node's map (`self.fqdn`, peers' DNS records), but the node keeps
presenting a certificate whose SAN is the old FQDN until its next scheduled renewal (< 3 days
left, about 4 days after issue), and services that verify the node's SAN by name see the old
name until then (`server/hostctl/commands.go:270-282`, `server/coord/nodeapi.go:129`).

### 13.6.5 Pinholes

- `pinhole add <from-node|tranche:NAME> <to-node> <ports> -reason TEXT [-expires 30d]`
  (`pinhole.add`): ports parsed as in policy (`tcp/22`, `udp/53-54`, `tcp/*`, `*`,
  comma-separated). `-expires` is `<N>d` or a Go duration; at most 90 days (§13.2.9). Prints
  `pinhole <id[:8]>: …`.
- `pinhole list`: `ID FROM TO PORTS EXPIRES REASON` (expired ones included).
- `pinhole revoke <id-prefix>` (`pinhole.revoke`): the prefix must match exactly one pinhole.

### 13.6.6 Policy

- `policy show`: the policy with names (`{"rules":[{"from":"user:alice","to":"self","ports":
  ["tcp/*","udp/*"]}]}`), indented JSON. Dangling ids print as `<ref> (missing)`.
- `policy set <file.json>` (`policy.set`): strict JSON (unknown fields rejected) of the named
  form; names resolved to ids; `ports` strings parsed as above. Replaces the whole policy.
- `policy test <from-node> <to-node> <proto/port>`: prints `ALLOW|DENY <from> -> <to> <port>
  (step: <step>)` and the reason (04).

### 13.6.7 Routes

- `route add <label> -to NODE:PORT [-https] -access public|user|mesh [-users a,b] [-groups g]
  -paths /p,/q [-methods GET,POST] [-body-limit 1048576] [-rate R] [-jail J] [-review 180d]
  [-gate-node NODE]` (`route.add`): scheme `http` unless `-https`; review = now + `-review`
  (`<N>d` or a duration, ≤ 180 days); gate = `-gate-node`, or the only gate tranche (error if
  there are zero or several). `geo` and `deny_anonymizers` cannot be set from the CLI.
- `route list`: `ROUTE TARGET ACCESS PATHS STATUS REVIEW BY`.
- `route disable|enable|delete <label>` (`route.<op>`).
- `route renew <label>` (`route.renew`): `renewed_at = now`, `review_at = now + 180 days`,
  `status = active`.

### 13.6.8 CA, audit, backup

- `ca status`: root CN, expiry, permitted/excluded names; table `TRANCHE INTERMEDIATE EXPIRES
  LEFT STATE` (`rotation due` when under 30 days).
- `ca rotate` (`ca.rotate` per tranche): rotate every tranche that is due (same as the hourly
  job, §13.9); prints `rotated: [names]`.
- `audit [-n 30] [-user NAME]`: newest first, at most `n` rows matching; columns `TIME (UTC)
  ACTOR KEY ACTION CHANGED` (CHANGED = table names). ACTOR is `<username>/<auth_class>[ via
  <host>]` or the host string; `-user NAME` keeps only rows whose actor is the user NAME
  (ACTOR starts with `NAME/`).
- `backup [-dir DIR]`: §13.3.4.

### 13.6.9 Releases

`release list`, `release publish <dir>`, `release offer <version>`: see 10. Releases live in
`<data>/releases` on disk, not in the store (no audit rows).

### 13.6.10 Relays and config

- `relay list`: relays sorted by priority then name: `RELAY PRIORITY STATUS SERVES ENDPOINTS DAY
  EGRESS/CAP USED REGISTRATIONS LAST SEEN` (decimal units, `unlimited` when the cap is 0).
- `relay show <name>`.
- `relay set <name> [--priority N] [--serves t1,t2|all] [--endpoint udp:HOST:PORT]…`
  (`relay.set`): at least one flag. Endpoints replace the list (deduplicated; host lowercased,
  trailing dot removed; IPv6 in brackets). Priority 0–2^32−1. `--serves all` or empty clears the
  list. Activation rule in §13.2.11.
- `relay disable|enable <name>` (`relay.disabled` / `relay.active`).
- `config show`: the six deployment variables (`relay_domain` shows `(not set)`).
- `config set relay_domain <domain>` (`config.set`): lowercased, trailing dot removed;
  `Deployment.Check` must pass, and every configured relay endpoint host must remain valid under
  the new domain. Any other variable: `"<name>" can't be changed after init; only relay_domain
  can`.

---

## 13.7 KEK and keys at rest (normative (data-compat))

Source: `server/ca/kek.go`, `server/ca/ca.go:75-115`.

- KEK file: 32 random bytes as 64 lowercase hex characters followed by `\n`; created with
  `O_EXCL` and mode 0400 (never overwritten). On load, surrounding whitespace is trimmed and the
  hex must decode to exactly 32 bytes.
- Cipher: AES-256-GCM, 12-byte random nonce. `Seal(name, pt)` = `nonce || ciphertext || tag`
  with associated data `"subspace-key:" + name`. For a key row, `name` is the key's `id`, so a
  sealed blob cannot be moved to another row. For backups, `name` is `backup`.
- Sealed plaintext: ECDSA keys (root, intermediates) as PKCS#8 DER; Ed25519 keys (SSH CAs,
  coordinator identity, route-assertion, relay-ticket) as the 32-byte seed.
- The KEK is never written to the store or to backups. Escrow (e.g. a secrets manager) is the
  operator's job, outside the binary.
- The root key is unsealed only while signing an intermediate; other keys are unsealed at
  startup and held in memory.

A coordinator that opens an existing store or backup MUST use exactly this format; a fresh
coordinator MAY protect keys differently.

---

## 13.8 TLS and ACME serving (normative for the externally visible parts)

Source: `server/cmd/hyperspace/main.go:325-381`, `core/acme/*.go`. TLS requirements toward nodes
(client-certificate verification, 409 identity rules) are in 01 and 03.

- One HTTPS listener (default `:443`) serves the web UI and the node API. TLS ≥ 1.2; ALPN
  `h2`, `http/1.1` (plus `acme-tls/1` when ACME is used). Client certificates are requested and
  verified per 01 (`c.TLSClientAuth`). HTTP server timeouts: header read 10 s, idle 2 min.
- Certificate for `control_host`: either a static pair (`-tls-cert`/`-tls-key`), or obtained
  from an ACME CA (default: Let's Encrypt production directory) for the single name
  `control_host`:
  - Challenge preference: **TLS-ALPN-01** on the HTTPS listener first; **HTTP-01** as a
    fallback on the HTTP listener, both offered to the CA. A ClientHello whose ALPN list is
    exactly `["acme-tls/1"]` gets the challenge certificate.
  - Certificate key: ECDSA P-256. Stored as `<data>/acme/<control_host lowercased>.pem` (private
    key PEM then chain PEM, 0600); ACME account key `<data>/acme/acme-account.key` (PKCS#8 PEM).
    A stored certificate is reused if it covers the name and is more than 30 days from expiry.
  - Renewal: 30 days before `NotAfter`. The manager re-checks at the renewal time but at least
    every 12 h (and at least 1 min apart); failures retry with backoff 1 min doubling to 1 h.
  - Until a certificate exists, TLS handshakes for normal clients fail (`acme: no certificate
    yet for …`).
- HTTP listener (default `:80`, only in ACME mode; `-http-listen ""` disables): serves
  `/.well-known/acme-challenge/` for HTTP-01 and answers every other request with **301** to
  `https://<control_host><request URI>`.
- `-dev`: plain HTTP on loopback, no TLS, no node API.

---

## 13.9 Background jobs (informative except where noted)

| Job | Where | Schedule | Effect |
|---|---|---|---|
| Intermediate rotation | `coord.RunMaintenance` (`coord/coord.go:191-241`) | At start, then hourly | For every tranche (relay included) whose newest intermediate expires within 30 days, or that has none: sign a new 90-day intermediate (capped at root expiry) and insert it (`ca.rotate`, actor `hyperspace:maintenance`). **Normative:** nodes' 7-day leaf certificates are capped at the intermediate's expiry, so a coordinator MUST rotate well before expiry. |
| ACME renewal | §13.8 | | |
| Relay usage persistence | on each relay sync (`coord/relay.go:113-153`) | | Persist the report when it is the relay's first report since this process started, its `day` or `cap_reached` changed, or ≥ 1 h since the last write (`relay.usage`). Each such write is a store commit, so it raises the map version and wakes every node and relay long-poll (03 §5.4). |
| Long-poll wake-ups | node sync, relay sync | | Wake on every store commit and every change in live node state (04, 08). |
| Backups | systemd timer `hyperspace-backup.timer` (12 §12.6.3) | daily (`OnCalendar=daily`, random delay up to 1 h, `Persistent=true`) | Not in-process. |
| Alerts | none in the binary | | Account-level alerting (e.g. on host access, KEK reads, backup reads) is deployment tooling (`deploy/aws/hyperspace.yaml`), not part of `hyperspace`. |

There is **no** expiry sweeper: expired sessions, registration links, pinholes, routes past
review and nodes past `key_expires_at` remain in the store and are treated as inactive whenever
they are read. **Interop note:** because these time-based transitions are not commits, they do
not raise the map version: a pinhole that expires, a route whose `review_at` passes or a node
whose `key_expires_at` passes is reflected only in maps built *after* the next unrelated commit
or live-state change (or after a node's lease forces `known_version: 0`, ≤ 24 h). Until then
peers keep the grants of their last map (`core/policy/policy.go:126,202,210` evaluate `now` only
at build time). A replacement coordinator SHOULD wake long-polls when such a deadline passes.
Pending enrollments are held in memory (at most 1000, 10-minute TTL; 02) and are
lost on restart. Live node state (endpoints, ports, NAT, last seen, versions) is memory-only and
starts empty after a restart.

**Map versions across restarts (changed in v0.2.1):** the network-map version is
`store seq + live-state counter` (`coord/coord.go:315-322`). Since v0.2.1 the live-state counter
starts at the process start time in Unix milliseconds (`coord/coord.go:81-85`) instead of 0, and
the long poll answers whenever the current version differs from `known_version`
(`coord/nodeapi.go:198-200`), so nodes holding a pre-restart map get the current one at once.
**Interop note:** a v0.2.0 coordinator stalled such nodes until the version caught up or their
24 h lease expired. A replacement coordinator MUST answer on any version difference and SHOULD
keep versions increasing across restarts. See 03 §5.5.

---

## 13.10 Address and subnet allocation (normative in effect)

- **Tranche subnet** (`db.FreeSubnet4`, `db.go:644-680`): without `-subnet`, the first /16 inside
  the mesh IPv4 prefix (scanning upward from its base address in /16 steps) that overlaps no
  existing tranche's `subnet4`. Fails if the mesh prefix is smaller than /16. An explicit subnet
  must be a canonical IPv4 prefix inside `mesh_cidr` that overlaps no other tranche.
- **Node IPv4** (`coord.FreeIP4`, `coord/coord.go:264-286`): the lowest address in the tranche's
  `subnet4`, starting at network + 1 and excluding the broadcast (last) address, not currently
  used as any node's `mesh_ip4`. Addresses of deleted or demoted nodes are reused immediately.
  Used at enrollment approval and by `node demote`. The relay tranche has no addresses.
- **IPv6**: not allocated in v0.2.1 (`mesh_ip6` stays empty; `subnet6` is never set).

---

## 13.11 Host `.env` (normative for a drop-in coordinator host)

Source: `core/dotenv/dotenv.go`, `server/hostenv/hostenv.go`, `server/db/init.go:42-73`.

Path: `-env`, default `/etc/hyperspace/.env`. A missing file means all defaults.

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

## 13.12 Docs vs code (v0.2.1)

- Note: docs/spec.md §3 lists `user delete` (blocked while nodes exist), groups, `tranche
  edit|delete`, `user key list|revoke`; v0.2.1 has none of these commands (§13.6).
- Note: docs/spec.md §3 says the credential `pq` flag is derived from `cose_alg`; v0.2.1 accepts
  no PQ algorithm, so every credential and session is classical.
- Note: docs/spec.md §0 says `.env` is re-read on SIGHUP; v0.2.1 reads it only at startup.
- Note: docs/spec.md §3d says intermediates rotate "about 30 days before expiry"; v0.2.1 checks
  hourly and rotates when under 30 days remain.
- Note: docs/spec.md §3 data model lists `restrict_scope`, `last_seen` and node `datapath`
  updates on check-in; v0.2.1 stores `restrict_scope` but ignores it, and keeps last-seen and
  check-in values in memory only.
- Note: docs/spec.md §5 says mutating admin commands need step-up; v0.2.1 host commands don't.

## 13.13 Open questions

- `credential.status = retired` and `flagged` have no clearing or retirement path in v0.2.1; a
  replacement may add one without affecting interop.
- `scripts/release.sh` takes the version as its argument, defaulting to `git describe --tags
  --always --dirty` (`scripts/release.sh:10`); v0.2.1 is untagged, so its release was built with
  the version given explicitly. The version string is expected to look like `v0.2.1`; the code
  itself does not enforce a format beyond what 10 describes.
