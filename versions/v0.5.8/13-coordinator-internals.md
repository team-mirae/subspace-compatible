<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 13. Coordinator internals

Release: **v0.5.8** (source commit f90ed2f, tag `v0.5.8`). Paths in citations are relative
to the source root. Copyright (c) 2026, Mirae Research.

This document describes what a from-scratch coordinator (`hyperspace` replacement) must
reproduce *behind* its network interfaces: the data model and its rules, store semantics that
show up externally (including the audit/SSH-log journal), initialization and migrations, host
settings, the admin command surface, TLS/ACME and mesh-TLS serving, key encryption at rest,
in-memory limits, background jobs and address allocation. The wire
protocols are in 02–11; the PKI profiles in 01; policy and network maps in 04.

**What v0.5.8 changes here** (upstream's round-4 fixes; `docs/spec.md` §10):

- **Three new tables** (`tombstone`, `renewal`, `restore`) and new `node` fields
  (`prev_cert_serial`, `prev_cert_not_after`, `prev_cert_until`, `node_certs`); `route` gains
  `cross_origin` and `compress` and has its `rate`, `jail` and `methods` checked; `restrict_scope`
  now has an effect; a user owns at most 100 nodes; a node can't leave a gate tranche
  (§13.2). A v0.5.7 coordinator can't open a store once any new table has been written
  (§13.5).
- **Unwatched tables**: commits that touch only credentials, sessions, registration links,
  relay usage, renewal records or the restore stamp no longer wake map long-polls (§13.3.1).
- **Store robustness**: no store call takes the state lock twice (`Watch`, `Seq` and journal
  reads are lock-free); a failed snapshot no longer fails the commit and is retried with
  backoff; the store reports its health, and `/healthz` answers 503 when the store is stuck or
  broken or the coordinator reports a problem (§13.3.5).
- **Backups** are `SSBK2` files with a sealed header (store sequence and snapshot time), named
  after the snapshot; `restore` prints both, can refuse an older backup (`-newer-than`,
  `-allow-older`), and stamps the store as restored; `backup` keeps the newest 30 files
  (`-keep`) (§13.3.4). v0.5.7 cannot restore a v0.5.8 backup.
- **`hyperspace serve`** refuses to start on a KEK or `.env` others can change, warns about the
  clock, caps connections, speaks TLS 1.3 only, holds maps back for 5 s after it starts, and
  has `-withhold-from-old-clients` (§13.5, §13.8).
- **Host commands**: `node reauthorize`, `node restrict`, `route edit`, `route add
  -cross-origin/-compress`, `backup -keep`, `restore -newer-than/-allow-older`; `node list`
  shows each node's client version; `status` shows health, unserved routes and key expiry;
  `node rename` and `node delete` revoke more; the audit actor is the socket's peer (§13.6).
- **Sign-in data**: at most 10 keys per user and 5 added per 24 h; a new registration link voids
  the user's older ones; suspension ends sessions and links (§13.2.3–§13.2.5, §13.2.12).
- **Background jobs**: expired sessions and spent registration links are deleted hourly;
  published releases beyond the newest three are removed (§13.9).
- **In memory**: a shared decoded view of the mesh, each node's last report (for
  `report_hash`), the coordinator's own problem list, gate poll slots; sent-map records now
  also hold the peer set, whether keys went by hash, and resend state (§13.9).

## 13.0 Normative scope

| Label | Meaning |
|---|---|
| **Normative** | A coordinator MUST behave this way for v0.5.7 and v0.5.8 clients, relays and zeropoint to work and for the mesh to keep its security properties (e.g. validation rules, tranche ceilings, relay tranche shape, key lifetimes nodes rely on). |
| **Normative (data-compat)** | Required only for a coordinator that must open an existing v0.2.x–v0.5.8 store directory or restore a v0.2.x–v0.5.8 backup (same root CA and coordinator identity, so nodes need not re-enroll). |
| **Informative** | How v0.5.8 is built; a replacement MAY differ. |

A coordinator that is initialized fresh does not need the store or backup formats, but it
does need every validation and cross-row rule in §13.2, because clients and relays assume
them (e.g. relays never appear as peers; node names are unique mesh-wide; a node's keys never
change).

---

## 13.1 Deployment configuration (normative)

Source: `core/validate/validate.go`, `server/db/db.go:250-306`.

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
problem; `core/validate/validate.go:106-156,178-207`):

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

Immutability (`server/db/db.go:293-303`): once written, every field except `relay_domain` is fixed.
`hyperspace config set relay_domain` is the only change path (§13.6.10).

**Uses of `mesh_cidr` beyond addressing (since v0.5.7;** the row and its rules are unchanged in
v0.5.8**):** every network map carries the prefixes as `mesh_ranges` (04 §3.1;
`server/coord/netmap.go:141`), and an address inside any of them that a node reports for
itself or a peer is dropped (03 §5.3; `server/coord/nodeapi.go:407-415`). **Interop note:**
rule 6 tests only a prefix's base address for being private, so a prefix shorter than /8 with
a private base address (`10.0.0.0/7`, or the whole ULA range `fc00::/7`) passes
`Deployment.Check`; a v0.5.7 client accepts a mesh range only if its prefix length is 8 or
more (04 §3.1, §11.1), so it would not route such a prefix to the mesh interface; its routes to
individual peers are not affected. A v0.5.8 client additionally requires every mesh range to
be private from its first address to its last (`docs/spec.md` §10, "Mesh ranges"), which such
a prefix is not, so it ignores it too.

> Note: docs/spec.md §0 describes `config set` for the other variables and a dual-RP-ID window.
> v0.5.8 refuses any change except `relay_domain`.

---

## 13.2 Data model (normative)

Source: `core/model/model.go`, `server/db/db.go`, `server/ca/ca.go:71-81`,
`server/store/schema.go:464-491`.

All rows are stored as Go `encoding/json` of the types below; unknown fields in stored rows
are ignored on load (`json.Unmarshal`). Times are `time.Time` (RFC 3339 with nanoseconds,
UTC as written by the store clock). `[]byte` is standard base64. `netip.Prefix`/`netip.Addr`
are text forms; an `omitzero` address or prefix is omitted when invalid/zero.

### 13.2.1 Identifiers and name rules

- **Row ids** (`db.NewID`, `server/db/db.go:269-276`): 16 random bytes, base32 standard alphabet, no
  padding, lowercased: 26 characters `[a-z2-7]`. Fixed ids: `deployment` (config), `host`
  (hoststate), `policy` (policy). Relay and relay-usage rows use the node id. Registration links
  use the hex SHA-256 of their token. Audit rows use the sequence number formatted `%020d`;
  SSH-log rows a random request id.
  Store ids must be non-empty and contain no `NUL` or `/` (`store/schema.go:Put`).
- **Label** (`validate.Label`): 1–63 bytes of `a-z`, `0-9`, `-`, no leading or trailing `-`,
  and not reserved. Used for node, tranche, route host and group names (and relay names in
  `relay enroll`).
- **Reserved labels**: `www`, `api`, `relay`, `_acme-challenge`, `_zp`, `hyperspace`,
  `subspace`, `zeropoint`, `localhost` (case-insensitive). Only the built-in relay tranche may
  be named `relay` (its validation skips `Label`).
- **Domain** (`validate.Domain`): 1–253 characters, at least two labels separated by `.`, each
  label either a valid Label or a reserved one. No trailing dot.
- **Username** (`core/model/model.go:78-90`): 1–32 bytes, first `a-z`, rest `a-z0-9-._`. Usernames are also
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
| `dnsrecord` | model.DNSRecord | lowercase FQDN | | `nodes` → node, `tranches` → tranche | new in v0.5.0 (§13.2.16) |
| `dnssettings` | DNSSettingsRow | `dns` | | none | new in v0.5.0 (§13.2.17) |
| `tombstone` | TombstoneRow | node id | | none | **new in v0.5.8** (§13.2.18) |
| `renewal` | RenewalRow | node id | | none | **new in v0.5.8** (§13.2.19); audit redacted; unwatched |
| `restore` | RestoreRow | `restore` | | none | **new in v0.5.8** (§13.2.20); unwatched |
| `audit` | AuditEntry | `%020d` seq | | | **journal table**, written only by the store |

v0.4.0 added `retiredcerts` to the v0.2.x/v0.3.x set, v0.5.0 added `dnsrecord` and
`dnssettings` (v0.5.1 to v0.5.7 add no table or field; v0.5.1 widened what a `dnsrecord`
row may hold, §13.2.16), and **v0.5.8 adds `tombstone`, `renewal` and `restore`**
(`server/db/db.go:47-59,160-215,565-608`). New fields since v0.2.x: `tranche.last_ip4`,
`node.node_cert_not_after`, `node.service_certs`, `node.revoked_certs`, and in v0.5.8
`node.prev_cert_serial`, `node.prev_cert_not_after`, `node.prev_cert_until`, `node.node_certs`,
`route.cross_origin`, `route.compress` (below). Journal tables can have no unique keys,
foreign keys or row checks (`server/store/schema.go:116-121`).

**Unwatched tables (new in v0.5.8;** `Table.Unwatched`, `server/store/schema.go:67-76`,
classification at `server/db/db.go:336-339`**).** A commit that changes only unwatched and
journal tables advances the commit sequence but not the *state sequence* that map versions and
long-poll wake-ups are built from (§13.3.1): `credential`, `session`, `reglink`, `relayusage`,
`renewal` and `restore` feed no network map, relay configuration or gate configuration. Up to
v0.5.7 every sign-in (sign count), session, registration link and persisted relay usage
report raised the map version and woke every waiting node and relay sync. A replacement
coordinator SHOULD likewise not wake long-polls for writes that change no map.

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

Cross-row (`checkUser`, `server/db/db.go:709-730`): the service user `svc-relay` must have roles exactly
`["member"]`; a tranche in `enroll_tranches` must be the relay tranche if and only if the user is
`svc-relay`.

Transitions: `active` ⇄ `suspended` (host `user suspend`/`user resume`). There is no delete.
A suspended user's nodes are inactive (§13.2.8), and the user cannot get a registration link.
**Since v0.5.8** `user suspend` also deletes the user's sessions and voids (marks used) their
unused registration links in the same commit, so resuming the user revives neither
(`EndUserAccess`, `server/auth/auth.go:186-210`); up to v0.5.7 a session or link from before the
suspension worked again after `user resume`. A user owns at most **100** nodes (v0.5.8,
§13.2.8).

`svc-relay` (`db.RelayServiceUser`): created on demand when an admin approves the first relay
enrollment (`server/coord/relay.go:98-116`), with display name `relay service user (no sign-in)`,
`["member"]`, `enroll_tranches` = [relay tranche]. It can never hold credentials or
registration links (`server/db/db.go:355-356,449-450`).

### 13.2.4 `credential`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `user_id` | string | Required. |
| `rp_id` | string | A Domain, or exactly `localhost` (dev mode). |
| `credential_id` | bytes | 1–1023 bytes. |
| `cose_alg` | int | `-7` (ES256) or `-8` (EdDSA); no PQ algorithm is accepted in v0.5.8 (`IsPQAlg` is always false). |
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
deleted in the same commit). `retired` exists in the schema but v0.5.8 never sets it: the
classical-auth sunset is enforced at sign-in time instead (§13.11). There is no command to clear
`flagged` in v0.5.8.

**New in v0.5.8** (`mayAddKey`, `server/auth/keys.go:15-33,74-92`): a signed-in user can add a
key on the account page only while holding fewer than **10** credentials that are not `removed`
and having created fewer than **5** in the last 24 hours (removed ones included). Registration
through a link (`user add`, `register-link`, `recover`) is not limited by this.

### 13.2.5 `session`

| Field | Type | Rules |
|---|---|---|
| `id` | string | Hex SHA-256 of the cookie token (the token itself is never stored). |
| `user_id`, `credential_id` | string | The credential must belong to the user. |
| `auth_class` | `classical` \| `pq` | Must equal the credential's class. |
| `issued_at`, `expires_at` | time | `expires_at` > `issued_at`. Lifetime 12 h, cut to the classical-auth cutoff for classical sessions (`server/auth/auth.go:549-554`). |

Sessions are deleted on logout, on key removal and (v0.5.8) on `user suspend`. **Since
v0.5.8** expired sessions, and classical sessions once the classical-auth cutoff has passed, are
deleted by the hourly auth maintenance job (§13.9); up to v0.5.7 they were never purged (only
rejected when used). A step-up replaces the session (02).

### 13.2.6 `group`

`id`, `name` (Label, unique), `members` (user ids, no duplicates). v0.5.8 has no command that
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
| `subnet6` | prefix, omitzero | Optional canonical IPv6 prefix inside `mesh_cidr`, non-overlapping. Immutable. v0.5.8 never sets it. |
| `created_at` | time | |
| `last_ip4` | addr, omitzero | **New in v0.3.x.** The address handed out last in this tranche: the allocation cursor of §13.10. Written by the coordinator in the same commit as an enrollment or demotion that allocates an address (so `node.enroll` and `node.demote` audit rows also list a `tranche` change). Absent on older rows and on the relay tranche. Not validated. |

Relay tranche shape (`core/model/model.go:289-300`): name `relay`, `exposed:true`, `routable:false`,
`gate:false`, no subnets; created with level 1000 (`coord.RelayTrancheLevel`) and description
`built-in: relays (docs/relay.md)`. One per mesh (enforced by the unique name).

Obsolete field: rows written before relays existed may carry `may_relay_for`; it is ignored on
load and dropped on the next write (`core/model/model.go:283-285`).

There is no tranche delete or edit command in v0.5.8; only `last_ip4` ever changes.

### 13.2.8 `node`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `owner_user_id` | string | Required. |
| `tranche_id` | string | Required. |
| `name` | string | Label; unique mesh-wide. |
| `mesh_ip4` | addr, omitzero | Non-relay: a host address inside the tranche's `subnet4`, not the network address; unique. Relay: absent. |
| `mesh_ip6` | addr, omitzero | Optional, inside `subnet6`; unique. Never assigned in v0.5.8. |
| `os`, `arch`, `client_version` | string, omitempty | As reported at enrollment (not updated afterwards; live values are kept in memory). |
| `datapath` | `""` \| `kernel` \| `userspace`, omitempty | Relays (which report `relay`) are stored with `""`. |
| `wg_pubkey` | bytes | Exactly 32 bytes; unique; immutable. |
| `mlkem_static_pubkey` | bytes | Exactly 1184 bytes (ML-KEM-768); immutable. |
| `node_cert_serial` | string, omitempty | Lowercase hex (`big.Int.Text(16)`) serial of the last issued node certificate. |
| `node_cert_not_after` | time, omitzero | **New in v0.3.x.** NotAfter of that certificate (written at enrollment and renewal; absent on rows last written by v0.2.x). |
| `prev_cert_serial`, `prev_cert_not_after` | string / time, omitempty / omitzero | **New in v0.5.8.** The certificate the last renewal was asked with (normally the one `node_cert_serial` replaced) and its NotAfter. Cleared by pruning 30 days (`RenewGrace`) after it expired. |
| `prev_cert_until` | time, omitzero | **New in v0.5.8.** Until this instant the previous certificate authenticates every call like the current one; afterwards, and up to 30 days after it expired, it is good for `/node/renew` only (03 §2.3, §7). Set to the previous certificate's NotAfter by a plain renewal (zero, i.e. renew-only at once, when the renewal changed owner, tranche or name, or the old certificate was retired or expired), and cut to *first use of the new certificate + 1 minute* by the commit `node.renew.used` (`server/coord/renew.go:244-268,400-403`). |
| `node_certs` | array of IssuedCert, omitempty | **New in v0.5.8.** Every unexpired node certificate issued to the node, the current one included (enrollment writes the first, every renewal appends; an adopted one is appended too, §13.2.20). At most 12 on record: a renewal that would exceed that is refused (`maxNodeCerts`, `server/coord/renew.go:57-63,382-384`). A certificate listed here and not expired is good for renewing (03 §7). |
| `service_certs` | array of IssuedCert, omitempty | **New in v0.3.x.** Unexpired service certificates issued to the node (03 §8), at most 64 after pruning. |
| `revoked_certs` | array of IssuedCert, omitempty | **New in v0.3.x.** Certificates of this node retired before expiry: its node certificate and service certificates at the time of a `node transfer`, a `node demote` or a non-strict renewal (03 §7). |
| `restrict_scope` | string, omitempty | **Has an effect since v0.5.8** (it was reserved and ignored up to v0.5.7). Comma-separated policy targets by id: `self`, `user:<id>`, `group:<id>`, `node:<id>`, `tranche:<id>`, blanks around entries trimmed; each must have one of those forms (`Node.Validate`, `core/model/model.go:500-505,509-522`). The node opens connections only to nodes one target matches (04). Only the empty string means unrestricted; a non-empty value whose entries match nothing (in a row written before this check) restricts the node to nothing. Set with `hyperspace node restrict` (§13.6.4). Not a foreign key: a dangling id matches nothing. |
| `key_expires_at` | time | Required. Enrollment time + 90 days (exposed tranche) or + 180 days (`KeyLifetime`, `server/coord/netmap.go:392-399`). **Since v0.5.8** `hyperspace node reauthorize` sets it to now + up to that lifetime (§13.6.4); up to v0.5.7 it was never extended and the node had to re-enroll. |
| `last_seen` | time, omitzero | Not written by v0.5.8 (last-seen is kept in memory). |
| `status` | `active` \| `disabled` \| `quarantined` | |
| `created_at` | time | |
| `enroll_credential_id` | string, omitempty | Key that approved enrollment; immutable once set. Plain id, not a foreign key. |
| `last_credential_id`, `last_credential_at` | string / time, omitempty / omitzero | Latest key approval (enrollment, touch-approved SSH). |

`IssuedCert` (`core/model/model.go:393-397`): `{"serial": <lowercase hex, as in
revoked_serials>, "not_after": <time>}`. Entries whose `not_after` has passed are dropped from
`node_certs`, `service_certs` and `revoked_certs`, and the `prev_cert_*` fields are cleared 30
days after the previous certificate expired (`PruneCerts`, `core/model/model.go:404-423`),
whenever the coordinator next writes the node for a renewal, a service certificate, a transfer,
a demotion or a rename; until then they stay in the row but are no longer listed as revoked.

The node's *live certificates* (`LiveCerts`, `core/model/model.go:425-449`) are the unexpired,
distinct entries among: the current certificate (`node_cert_serial`, with `node_cert_not_after`
or a supplied fallback), the previous one (`prev_cert_*`), every `node_certs` entry, and every
`service_certs` entry. Retiring (`RetireCerts`, `core/model/model.go:451-464`) appends every
live certificate not already listed to `revoked_certs` and empties `service_certs`. **Changed in
v0.5.8:** up to v0.5.7 only the current node certificate and the service certificates were
retired, so a superseded node certificate that had not expired stayed valid (finding #49). The
fallback NotAfter is the presented leaf's NotAfter on renewal and now + the node-certificate
lifetime (`ca.LeafLifetime`) for host commands (v0.5.7: now + 7 days). No check validates these
fields.

These fields feed the revocation list sent in maps, gate configs and relay syncs
(`revokedSerials`, `server/coord/netmap.go:412-448`): for every node that is **not active**,
all its live certificates (v0.5.8; up to v0.5.7 only its `node_cert_serial` and its unexpired
`service_certs`); for every node, its unexpired `revoked_certs`; and (new in v0.4.0) every
unexpired row of `retiredcerts` (§13.2.15); sorted, duplicates removed. (v0.2.x listed only
inactive nodes' current `node_cert_serial`.)

Cross-row (`checkNode`, `server/db/db.go:816-900`):
- Relay-tranche nodes have no mesh address; other nodes need a valid one as above.
- A node is in the relay tranche if and only if its owner is `svc-relay`.
- When the owner changes (or on insert), the owner's `enroll_tranches` must contain the node's
  tranche. (So `node transfer` requires the new owner to be allowed in that tranche.)
- **New in v0.5.8:** when the owner changes (or on insert), the owner may then own at most
  `MaxNodesPerUser` = **100** nodes: `user "<u>" already owns 100 nodes, the most one user may;
  delete one first` (`core/model/model.go:332-333`). This applies to enrollment approval and
  `node transfer` alike (and to `svc-relay`).
- Keys (`wg_pubkey`, `mlkem_static_pubkey`) never change; new keys mean a new node.
- Tranche change is allowed only toward a strictly higher level (less trusted), never into or
  out of the relay tranche, never into a gate tranche, and (**new in v0.5.8**, finding #55)
  never out of a gate tranche (`nodes can't be moved out of a gate tranche; delete the node and
  enroll it fresh`). Also new in v0.5.8: a node that a route targets can't move to a tranche
  that is not routable (`route "<host>" publishes "<node>", and tranche "<t>" is not routable:
  delete the route first`); routable means `routable`, level ≠ 0, not gate, not relay
  (`routableTranche`, `server/db/db.go:903`).

**Active** (`core/policy/policy.go:147-156`): `status == active` AND now < `key_expires_at` AND
the owner exists and is `active`. Only active nodes appear in network maps, get certificates
renewed, and may call the relay and gate APIs (04).

Transitions: `active` ⇄ `quarantined` (`node quarantine` / `node release`), `active` ⇄
`disabled` (`node disable` / `node enable`); any status can be set from any other by these
commands. `node delete` removes the row (blocked while a pinhole, route or policy rule refers to
it); since v0.4.0 its unexpired certificates move to `retiredcerts` and stay on the revocation
list until they expire (§13.2.15).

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

Cross-row (`checkPinhole`, `server/db/db.go:905-941`): neither end in the relay tranche; source not in a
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
| `methods` | array, omitempty | **Since v0.5.8**, while the route is `active`: each one of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, compared case-insensitively (host commands upper-case what they store). |
| `body_limit` | int64, omitempty | ≥ 0. |
| `rate` | string, omitempty | **Since v0.5.8**, while active: `""` (zeropoint's default) or `N/s`, `N/m`, `N/h` with N a plain positive decimal (digits and at most one `.`; no sign, exponent, `Inf`, `NaN`). Up to v0.5.7 not validated. |
| `jail` | string, omitempty | **Since v0.5.8**, while active: `""` or `N/D`, N a positive whole number of strikes and D a positive Go duration (`20/10m`, `5/24h`). Up to v0.5.7 not validated. |
| `geo` | string, omitempty | Not validated; passed to zeropoint (11). |
| `deny_anonymizers` | bool, omitempty | |
| `cross_origin` | bool, omitempty | **New in v0.5.8.** Lets other sites' pages send state-changing requests and WebSocket upgrades to a `user`/`mesh` route (11). |
| `compress` | bool, omitempty | **New in v0.5.8.** zeropoint gzips compressible responses (11). Only on `public` routes: `compress is for public routes only: …`. |
| `review_at` | time | 0 < `review_at − max(created_at, renewed_at)` ≤ 180 days; must be in the future when an active route's review date or status changes. |
| `created_by` | user id | |
| `created_at`, `renewed_at` (omitzero) | time | |
| `status` | `active` \| `disabled` | |

The rate, jail and methods rules (`Route.CheckRules`, `core/model/model.go:699-763`) are
checked only for an `active` route, so a route stored by v0.5.7 with a rule zeropoint can't read
can still be disabled. A route is served only while `status == active`, now < `review_at`, the
target node is active and (**new in v0.5.8**, finding #74) its stored rules pass
`CheckRules`; an active route that fails it is left out of every gate configuration and shown
as not served by `route list` and `status` (`server/coord/gate.go:149-166`). Up to v0.5.7
zeropoint fell back to its defaults for a rule it could not parse.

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
(`server/coord/enroll.go:368`). Becomes `active` automatically when one `relay set` call gives it
both `--priority` and endpoints while it is still in that fresh state (disabled, no endpoints);
endpoints set without `--priority` end the fresh state and leave it disabled
(`server/hostctl/relay.go:226-251`). Later `relay disable` /
`relay enable` toggle it (enable needs endpoints).

RelayUsageRow (id = node id): `node_id`, `report` (the relay's last persisted
`RelaySyncRequest`, 08 §4.5; in rows written by v0.5.6 or later its `day` is a date or empty, 08 §4.2),
`at` (time). No foreign keys. **Unwatched since v0.5.8** (§13.2.2): persisting a report no
longer raises the map version or wakes any long-poll.

`serves` is now also sent to the relay itself and drives the per-relay ticket bundles in maps
(`relay_tickets`, 04 and 08; new in v0.5.8); the row is unchanged.

### 13.2.12 `reglink`

`id` (hex SHA-256 of the token), `user_id`, `created_at`, `expires_at` (must be after
`created_at`), `used_at` (omitzero). Once written, only `used_at` may be set, once. The token is
32 random bytes, base64url without padding; the link is `<origin>/register/<token>`
(`server/auth/auth.go:119-130,157-184`). Lifetime default 1 h, at most 7 days. Audit rows show
only `{user_id, expires_at, used}`. **Since v0.5.8** issuing a link sets `used_at` on every
earlier unused link of the user in the same commit (only the newest link works), `user suspend`
does the same (`voidLinks`, `server/auth/auth.go:186-195`), and used or expired links are
deleted by the hourly auth maintenance job (§13.9); up to v0.5.7 every unexpired link stayed
valid and no link row was ever deleted.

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
validity covers now (`server/ca/ca.go:394-405`). The coordinator's mesh TLS key (§13.8) is **not** a `key`
row: it is generated in memory and never stored.

### 13.2.14 `policy`, `sshlog`, `hoststate`

- `policy` (one row, id `policy`): `{"id":"policy","policy":{"rules":[{from, to, ports, ssh_as?,
  require_touch?, ssh_forwarding?}]}}` with references in `kind:id` form (`*`, `self`,
  `user:<id>`, `group:<id>`, `node:<id>`, `tranche:<id>`). `ssh_forwarding` (bool, omitempty) is
  new in v0.3.x and requires a non-empty `ssh_as` (`policy.Validate`). **Since v0.5.8** every
  `ssh_as` entry must be a POSIX login name: 1–32 bytes of ASCII letters, digits, `.`, `_`, `-`,
  not starting with `-` (`validate.LoginName`, `core/validate/validate.go:43-60`); a stored
  policy that violates it can't be written again until corrected. Default at init: one rule
  `from "*"`, `to "self"`, ports tcp/1-65535 and udp/1-65535 (`core/policy/policy.go:55-60`).
  Semantics in 04 and 09. A v0.2.x coordinator reading a v0.5.8 policy row ignores
  `ssh_forwarding`.
- `sshlog` (journal table, no foreign keys): `id`, `kind` (`user`|`host`), `node_id`,
  `target_id` (omitempty), `principals` (for user certificates: **since v0.5.7** exactly one,
  the target-bound `login@<fqdn>`; rows written by v0.3.x to v0.5.6 can also list the plain
  login, which those coordinators added for legacy targets; 09), `key_id`, `touch` (omitempty),
  `issued`, `expires` (09). **Since v0.5.8**, if the commit that records an SSH certificate fails,
  the certificate is still issued, the row's full content is written to the process log at error
  level (`SSH CERTIFICATE ISSUED WITHOUT A STORE RECORD: …`) and the coordinator reports itself
  unhealthy until restarted (§13.3.5; `recordSSH`, `server/coord/ssh.go:241-271`).
- `hoststate` (id `host`): `classical_auth_sunset` string, the sunset value seen at the last
  start (§13.11).

---

### 13.2.15 `retiredcerts` (new in v0.4.0)

The unexpired certificates of deleted nodes, kept so they stay on the revocation list
(`server/db/db.go:150-158`, table at `server/db/db.go:560-563`):

| Field | Type | Rules |
|---|---|---|
| `serial` | string | Row id; lowercase hex, as in `revoked_serials`. |
| `not_after` | time | The certificate's NotAfter; the row stops contributing once `now ≥ not_after`. |
| `node_id`, `node_name` | string | The deleted node (informative). |
| `retired_at` | time | When `node delete` ran. |

Rows are written only by `node delete` (`RetireNodeCerts`, `server/coord/netmap.go:479-505`),
which first deletes every row whose certificate has expired; nothing else prunes the table.
**Since v0.5.8** a deletion records the node's live certificates (§13.2.8: current, previous,
every `node_certs` entry, service certificates) and its `revoked_certs`; up to v0.5.7 it recorded
only the current node certificate, the service certificates and `revoked_certs`. `Snapshot`
(`server/coord/coord.go:437-439`) passes the rows to `revokedSerials`.

### 13.2.16 `dnsrecord` (new in v0.5.0)

Operator-defined DNS names (`core/model/model.go:842-916`, table and checks at
`server/db/db.go:610-692`): names under `mesh_domain` and, **new in v0.5.1**, *overrides* of
names outside it, which a node answers for the name and every name under it ahead of any
resolver (04 §14.1). Delivery to nodes is in 04 §5.1.

| Field | Type | Rules |
|---|---|---|
| `name` | string | Row id. Lowercase, no trailing dot, a valid domain (`validate.Domain`: at least two labels), not `mesh_domain` itself. **Under `mesh_domain`:** not `hyperspace.<mesh_domain>`, not a tranche zone `<t>.<mesh_domain>`, not an existing node's FQDN. **Any other name (v0.5.1; v0.5.0 refused these):** must not be a name above `mesh_domain`, and must not be, or be a name above, `control_host`, `webauthn_rp_id`, `gate_domain` or (when set) `relay_domain`. |
| `nodes` | []string, omitempty | Node ids (foreign keys: a node can't be deleted while a record points at it). Each must have a mesh address (relays can't be targets). Distinct, non-empty. |
| `addrs` | []string, omitempty | IP literals (A for IPv4, AAAA for IPv6); not multicast, zoned or IPv4-mapped; distinct; none inside any `mesh_cidr` prefix (name the node instead). Since v0.5.1 the unspecified addresses `0.0.0.0` and `::` are accepted (v0.5.0 refused them), on mesh names and overrides alike: they block the name. |
| `tranches` | []string, omitempty | Tranche ids (foreign keys) limiting which nodes receive the record; empty: all. |
| `comment` | string, omitempty | Why the record exists; ≤ 500 bytes, no control characters. |
| `created_by`, `updated_by` | string | Store actor (`host:<user>` for host commands). |
| `created_at`, `updated_at` | time | |

`nodes` and `addrs` together hold 1–16 targets. Node rows are checked the other way too: a
node can't be inserted, renamed or moved to another tranche if its new FQDN is a record's
name (`server/db/db.go:824`).

Name placement errors (`server/db/db.go:642-674`; each is wrapped as a store constraint
error naming the row), in the order checked: `dns name "<name>" is the mesh domain itself`;
for a name outside the mesh domain, `dns name "<name>" contains the mesh domain <mesh_domain>`
and `dns name "<name>" would override <what> <value>`, where `<what>` is `the coordinator's
host (control_host)`, `the sign-in domain (webauthn_rp_id)`, `the gate domain` or `the relay
domain` (checked in that order); then `dns name "<name>" is the coordinator's mesh TLS
name`, `dns name "<name>" is tranche <t>'s zone` and `dns name "<name>" is node <n>'s name`.
v0.5.0's `dns name "<name>" must be under the mesh domain <mesh_domain>` no longer exists.

**Interop note:** the override check refuses only the protected name itself and names above
it. A name *under* one of them is accepted (v0.5.1 to v0.5.8): `<relay>.<relay_domain>` (a relay's
endpoint host), `<label>.<gate_domain>` (a gate route's host) or a name under `control_host`
can be overridden.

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

What is kept of a deleted node for relays (`TombstoneRow`, `server/db/db.go:160-171`, table at
`server/db/db.go:566-575`; finding #50):

| Field | Type | Rules |
|---|---|---|
| `node_id` | string | Row id. |
| `node_name` | string | Informative. |
| `wg_pubkey` | bytes | Exactly 32 bytes. |
| `deleted_at` | time | When `node delete` ran. |
| `until` | time | Must be after `deleted_at`: `deleted_at` + the map lease (`api.NetMapLeaseValid`, 24 h). |

A deleted node is in no snapshot, so nothing else names its WireGuard key, yet the relay tickets
its last map carried stay good at every relay for up to a lease. Rows are written by `node
delete` for every node outside the relay tranche (`RetireNode`, `server/coord/netmap.go:451-477`),
which first deletes every row whose `until` has passed; nothing else prunes the table. While a
row is in force its key is added to the relays' denylist (08), and the coordinator's map view
is rebuilt when it lapses (`server/coord/mesh.go:78-83`). No foreign keys. The table is
watched: writing it wakes relay long-polls.

### 13.2.19 `renewal` (new in v0.5.8)

A node's last certificate renewal, so that a renewal asked again with the same certificate gets
the same chain instead of a refusal or a second certificate (finding #93; `RenewalRow`,
`server/db/db.go:173-188`, table at `server/db/db.go:577-595`):

| Field | Type | Rules |
|---|---|---|
| `node_id` | string | Row id. |
| `from` | string | Serial (hex) of the certificate the renewal was asked with. Non-empty. |
| `serial` | string | Serial of the certificate issued. Non-empty. |
| `chain` | array of bytes | DER `[node certificate, intermediate]`, as returned. Non-empty. |
| `not_after` | time | The issued certificate's NotAfter. |
| `at` | time | When it was issued. |

Written (replacing the node's previous row) by every renewal that issues a certificate; each
renewal also deletes other nodes' rows whose `not_after` has passed; `node delete` deletes the
node's row (`server/coord/renew.go:407-420`, `server/coord/netmap.go:467-471`). Read only when a
node renews: the stored chain is returned when the request presents the certificate `from`, the
row's `serial` is still the node's `node_cert_serial`, it has not expired or been retired, the
node is active and the certificate names the node as the record does now (owner, tranche, FQDN)
(`renewedAlready`, `server/coord/renew.go:270-294`). Audit rows show only `{node_id, from,
serial, not_after}`. Unwatched; no foreign keys.

### 13.2.20 `restore` (new in v0.5.8)

One row, id `restore`, written by `hyperspace restore` (`db.MarkRestored`, commit `restore`;
`server/db/db.go:189-215`): `{"id":"restore","at":<time of the restore>,"seq":<the backup's
store sequence>}`; `at` must be set. For **7 days** after `at`, a node renewing with a
certificate the store does not know is *adopted* when the certificate passes the renewal
chain check (03 §7; expired up to 30 days included), is newer (later NotAfter) than the recorded current one, and names the node exactly
as the restored record does (owner, tranche, single FQDN): the renewal is committed as
`node.renew.adopt`, the presented certificate is added to `node_certs`, and a warning is logged
(`adoptable`, `server/coord/renew.go:57-59,163-182`). A later restore replaces the row. Unwatched.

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

**State sequence (normative in effect, new in v0.3.x).** Besides the commit sequence `seq`, the
store tracks the sequence of the last commit that changed a *watched* table (any table that is
neither a journal table nor, since v0.5.8, unwatched, §13.2.2); long-polls wake only on such
commits and map versions are built from it (03 §5.5, `Store.Watch`,
`server/store/store.go:430-445,575-596`). A commit that writes only journal rows (plus its
audit row) — `ssh.host-cert`, `ssh.cert` without a touch — changes no map, and since v0.5.8
neither does one that writes only unwatched tables: a sign-in, a step-up, a session, a key
rename or reorder, a registration link, a persisted relay usage report, the renewal record or
the restore stamp. (A renewal also writes the `node` row, which is watched; so does the
`node.renew.used` commit of a renewed certificate's first use, 03 §7.) After an open the state
sequence equals the last commit's sequence. A replacement coordinator SHOULD likewise not wake
every node for writes that change no map.

**No nested reads (v0.5.8, finding #92).** `Watch`, `Seq`, `Health` and journal reads take no
store lock; up to v0.5.7 they took the state read lock, so a call made inside a read view could
wait behind a commit that was itself waiting for that view, and the coordinator froze. Upstream
panics on a nested store call in tests only (`server/store/nesting.go`). Informative: a
replacement must simply not deadlock.

A replacement coordinator MUST enforce the same constraints; how it stores them is its own
affair.

### 13.3.2 Audit log (informative format; the existence of an audit trail is normative per spec §3)

Each commit appends one `audit` row in the same atomic record:

| JSON name | Type | Meaning |
|---|---|---|
| `seq` | uint64 | Commit sequence number. |
| `time` | time | Commit time (UTC). |
| `actor` | object | `user_id`, `credential_id`, `auth_class`, `host` (all omitempty). |
| `action` | string | e.g. `init`, `init.pki`, `tranche.add`, `tranche.relay`, `node.enroll`, `node.renew`, `node.service-cert` (new), `node.status.quarantined`, `node.transfer`, `node.demote`, `ca.rotate`, `relay.usage`, `ssh.cert`, `ssh.host-cert`, `session.create`, `host.env`, `config.set`; new in v0.5.8: `node.renew.adopt`, `node.renew.used`, `node.reauthorize`, `node.restrict`, `route.edit`, `auth.prune`, `restore`. |
| `changes` | array | `{table, id, before?, after?}`; `before`/`after` are the row JSON (redacted for `reglink` and `key`), absent for insert/delete. |

Actor conventions: host shell `{"host":"host:<user>@<hostname>"}` (since v0.5.8 `<user>` is the
control socket peer, §13.6); maintenance jobs (rotation, and since v0.5.8 auth pruning)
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
| 4 | 4 | Payload length, uint32 little-endian (≤ 256 MiB; since v0.3.x writing more is refused too). |
| 8 | 4 | CRC-32C (Castagnoli) of bytes 0–7, LE. |
| 12 | 4 | CRC-32C of the payload, LE. |
| 16 | n | Payload: JSON. |

Log record payload: `{"seq":N,"time":T,"ops":[{"t":<table>,"id":<id>,"v":<row JSON>},…]}`; a
delete op has no `v`. The audit row is the last op. Records are appended and fsynced per commit.
Journal-table rows (`audit`, `sshlog`) are in the log record like any other op.

Snapshot payload: `{"format":1,"seq":N,"time":T,"tables":{<table>:{<id>:<row JSON>}}}`, the
**non-journal** tables (v0.3.x; v0.2.x snapshots also held `audit` and `sshlog`). **Since
v0.4.1** tables with no rows are left out of the `snapshot` file (`server/store/store.go:639-655`);
opening creates every schema table anyway, so readers MUST treat a missing table as empty. (A
backup's snapshot lists every table, empty ones included, §13.3.4.) Written
atomically (temporary `.tmp-snapshot-*`, fsync, rename, fsync dir), then the log is replaced by
an empty file. Taken every 1000 commits and when the store is closed (if anything changed).
Before the log is reset, the journal is fsynced.

**Failed snapshots (changed in v0.5.8, finding #65;** `server/store/health.go:70-122`**).** The
snapshot due after a commit no longer fails that commit: the commit is already durable in the
log. The store records the error, logs it, keeps committing (the log grows), and tries again at
the first commit at least 1 min after the failure, then 2, 4, … up to 64 min and at most once an
hour. A snapshot that fails because the state is too large for one frame (> 256 MiB) stops
automatic snapshots and backups until the store is reopened. A success clears the state. Up to
v0.5.7 the commit returned an error (callers treated the commit as failed: sign-in set no
cookie, an approved enrollment got no certificate) and every later commit retried the snapshot
under the writer lock. An I/O failure on the log or the journal still makes the store refuse
every later commit until it is reopened (*broken*).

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
A table name the schema doesn't know (in snapshot or log) is corruption, so a coordinator
cannot open a store written by a version with additional tables.

### 13.3.4 Backups and restore (normative (data-compat))

`hyperspace backup [-dir DIR] [-keep N]` (`server/hostctl/commands.go:752-787`,
`server/store/store.go:717-763`): hold writers off only while one moment is pinned (the rows as
they are and the journal files open at their present lengths; **since v0.5.8** encoding and
reading happen after the writer lock is released, so commits no longer wait for a backup), take
a consistent full snapshot (same payload and frame as `snapshot`, every table listed, empty ones
included, without touching the log) and append journal frames — the whole current `journal`
file plus rotated files, newest first, as long as the total stays ≤ 64 MiB, written oldest
first — seal it, and write `<dir>/hyperspace-<T>-seq<N>.ssbk` (mode 0600; dir default
`<data>/backups`, created 0700), where `<T>` is UTC `YYYYMMDDTHHMMSSZ` and `<N>` the store
sequence. **Since v0.5.8** `<T>` is the snapshot's own time (the `time` inside it); up to v0.5.7
it was the time the command finished, a moment later. Prints the path.

**Retention (new in v0.5.8, finding #123;** `pruneBackups`, `server/hostctl/commands.go:799-830`**).**
After writing, `backup` deletes the oldest regular files in DIR whose names start with
`hyperspace-` and end in `.ssbk` (sorted by name, i.e. by time) until **N** remain (`-keep`,
default **30**; `0` keeps all; negative is an error). It prints `removed <k> older backups
(keeping the newest <N>)`; a failure to remove is printed and does not fail the backup. Up to
v0.5.7 local backups were never removed. Uploaded copies (the backup unit's upload hook, 12) are
not touched.

File format (`server/ca/kek.go:125-216`). **v0.5.8 writes `SSBK2`** (finding #69):

| Offset | Size | Content |
|---|---|---|
| 0 | 6 | ASCII `SSBK2\n` |
| 6 | 4 | `L`, uint32 big-endian: length of the header (at most 4096) |
| 10 | L | Header: JSON `{"format":2,"seq":<store seq>,"time":<snapshot time, RFC 3339 UTC>}` (`BackupHeader`) |
| 10+L | 12 | AES-GCM nonce |
| 22+L | rest | AES-256-GCM ciphertext + 16-byte tag of the plaintext: the framed snapshot followed by zero or more journal frames; key = KEK, AAD = ASCII `subspace-backup:2\n` followed by the header bytes exactly as stored |

The header is readable without the KEK and bound to the content by the AAD: a changed header,
or one moved onto another backup, does not open. `seq` and `time` equal those of the snapshot
inside. The `SSBK1` format of v0.3.x–v0.5.7 is still read:

| Offset | Size | Content |
|---|---|---|
| 0 | 6 | ASCII `SSBK1\n` |
| 6 | 12 | AES-GCM nonce |
| 18 | rest | AES-256-GCM ciphertext + tag of the same plaintext; key = KEK, AAD = `subspace-key:backup` |

The KEK is never in the backup. Restore (`hyperspace restore <file> [-data DIR] [-newer-than REF
[-allow-older]]`, `server/cmd/hyperspace/main.go:514-570`, `server/cmd/hyperspace/restore.go`,
`server/store/store.go:784-821`):

1. Decrypt (either format). For `SSBK2`, the header must describe the snapshot inside (same
   `seq` and `time`), else `the backup's header (…) does not describe the snapshot inside it`.
   Print `Backup: store seq <N>, snapshot taken <RFC 3339> (format <1|2>).`
2. **New in v0.5.8.** With `-newer-than REF`, refuse a backup older than REF unless
   `-allow-older` is given (`-allow-older` alone is an error). REF is `seq:N` (older = lower
   sequence), an RFC 3339 time or `YYYY-MM-DD` (older = snapshot time more than 1 minute before
   it), or a backup file name or path as `backup` names them (older = more than 1 minute before
   the name's time, or, when taken before the end of the name's second, with a lower sequence
   than the name's).
   The file name of the backup being restored is never trusted. Without `-newer-than` a warning
   to check that it is the newest backup is printed.
3. Require an empty or absent target directory, check the snapshot frame, that the rest is a
   sequence of whole valid frames, `format` 1 and that every table is known; write the snapshot
   as `snapshot` and the journal frames (if any) as `journal`.
4. Open the store and unseal the keys to prove the KEK matches, then (**new in v0.5.8**) commit
   `restore` writing the `restore` row (§13.2.20) with the backup's sequence.

Because the root, intermediates and coordinator identity are restored unchanged, nodes and
relays reconnect without re-enrolling; since v0.5.8 a node that renewed its certificate after the
backup was taken renews with it during the next 7 days (§13.2.20), where up to v0.5.7 it got 401
and had to re-enroll. Audit history older than what the backup held is only in the archived
`journal.*` files.

**Interop note (data-compat):** a v0.5.8 coordinator restores `SSBK1` backups of v0.3.x–v0.5.7
and v0.2.x backups (snapshot only; the audit and SSH-log rows in it are migrated on first open).
**A v0.5.7 or older coordinator cannot restore a v0.5.8 backup** (`ca: not a hyperspace backup`
for the `SSBK2` magic; the snapshot inside also names the three new tables). Keep a backup taken
before the upgrade if a rollback may be needed. A v0.2.x coordinator also refuses a v0.3.x–v0.5.7
backup that carries journal frames (it requires the snapshot frame to be the whole file:
`backup fails its checksum`).

### 13.3.5 Health and `/healthz` (new in v0.5.8; informative except where noted)

The store keeps its own condition (`Store.Health`, `server/store/health.go:12-61`): *broken*
(an I/O failure on the log or journal; every commit refused until reopened), a failing snapshot
with its count of failures in a row and the next retry, *snapshots stopped* (state too large),
and the number of commits held only by the log. The coordinator keeps a list of its own problems,
each kept until the process ends (`Coordinator.Health`, `server/coord/coord.go:182-218`); in
v0.5.8 the only one is an SSH certificate issued without a store record (§13.2.14).

`GET /healthz` on the HTTPS listener (`server/web/web.go:251-278`):

1. `Store.Check(2 s)` (`server/store/health.go:154-191`): fails if the store is closed or
   broken, or if an empty read view or taking the writer lock does not complete within 2 s
   (one probe of each runs at a time; later callers wait on it). A failing snapshot does not
   fail the check.
2. Then, if the coordinator lists any problem, fail.
3. Failure: **503** `text/plain` body `unhealthy` and an error log line; success: **200**
   `ok\n`.

Up to v0.5.7 `/healthz` always answered `200 ok` while the process ran, also with the store
frozen (finding #92). It needs no client certificate and is rate limited by nothing but the
listener's connection caps (§13.8). Nodes and relays do not call it; it is for whatever
supervises the coordinator. `hyperspace status` shows the same information (§13.6.1).

---

## 13.4 `hyperspace init` (normative in outcome)

Source: `server/cmd/hyperspace/main.go:106-206`, `server/db/init.go`,
`server/coord/coord.go:219-245`, `server/coord/relay.go:52-96`.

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

On every `hyperspace serve` (`server/cmd/hyperspace/main.go:251-347`), before serving:

0. **New in v0.5.8 (finding #86;** `checkHostFiles`, `server/cmd/hyperspace/main.go:443-458`,
   `server/hostenv/hostenv.go:116-161`**).** Before anything is opened, refuse to start
   (`refusing to start: …`) unless: the `.env` file, if it exists, is a regular file owned by
   root or by the effective uid hyperspace runs as and not writable by group or others (a
   missing `.env` is fine); and the KEK file exists, is a regular file, has mode exactly 0400
   and is owned by the effective uid. Up to v0.5.7 a wrong KEK mode or owner was only a warning
   and `.env` was not checked. (`init`, `restore` and host commands run without a server do not
   make these checks.)
1. Load `.env`; log a warning if the sunset was defaulted and for each unknown variable.
2. Load the KEK; open the store (log `seq`, snapshot seq, replay count, `migrated_to_journal`
   count, torn tail), including the journal migration below; refuse with
   `store is not initialized; run hyperspace init` if there is no config row. **New in
   v0.5.8:** warn (`the host clock looks wrong: …`) when the clock reads more than 2 minutes
   before the newest commit time in the store (it went backwards) or, on Linux, when the
   kernel reports it unsynchronized (`adjtimex`: `TIME_ERROR` or `STA_UNSYNC`)
   (`server/hostenv/hostenv.go:95-114`, `server/hostenv/clock_linux.go`). A warning only.
   Also log that clients older than v0.5.8 are still told what v0.5.7 told them unless
   `-withhold-from-old-clients` is set (04).
3. Unseal the authority: every key except the root is unsealed and kept in memory; the root
   stays sealed and is unsealed only while signing an intermediate or the mesh TLS certificate.
4. `EnsureRouteKey`: if no `route-assertion` key exists (stores from before zeropoint support),
   create one (commit `ca.route-key`).
5. `EnsureRelay` (stores from before relays): create the relay-ticket key if missing and the
   relay tranche + intermediate if missing. Idempotent.
6. Record the host settings; if the sunset changed since the last start, log a warning (with
   whether it was postponed).
7. Log the classical-auth sunset status; log CRITICAL when any admin lacks a PQ credential and
   30 days or fewer remain before the cutoff (`server/auth/sunset.go:113`). In v0.5.8 every
   credential is classical, so this fires from 30 days before the cutoff onward (also after
   it has passed) whenever an active admin exists (informative).
8. Open the host-command control socket; start the maintenance job (§13.9; its first run
   rotates due intermediates and issues the mesh TLS certificate), since v0.5.6 the expiry job,
   and since v0.5.8 the auth maintenance job (§13.9). Open the HTTPS listener with its
   connection caps (§13.8); outside `-dev` mode, issue the mesh TLS certificate (§13.8) —
   failure aborts startup with `mesh TLS certificate: …` — and wrap the listener in TLS.

**Start hold (new in v0.5.8;** `Coordinator.StartHold` = `DefaultStartHold` = **5 s**,
`server/coord/coord.go:54-60,161-172`, `server/coord/nodeapi.go:241-248`**).** For 5 s of wall
clock after the coordinator process started, a node sync with `known_version ≠ 0` waits out the
rest of those 5 s before anything else happens (a sync with `known_version = 0` is not held).
Live state is in memory only, so after a restart every node's first sync is a counted change
in every map it is in; held, each node is sent one map built after the others have reported,
instead of about one per peer (finding P7). The 5 s plus the 55 s long-poll and pacing stays
below the client's 70 s response-header timeout (03 §5.4, §6.4).

Other compatibility in the data model: tranche rows carrying the obsolete `may_relay_for` field
load fine and lose it on the next write; credentials without `position` sort by `created_at`;
tranches without `last_ip4` start the round-robin cursor at their highest used address
(§13.10); nodes without `node_cert_not_after` fall back as described in §13.2.8.

**Journal migration (new in v0.3.x; `server/store/store.go:234-283,398-418`).** When a store's
snapshot still holds `audit` or `sshlog` rows (written by v0.2.x), the first open by v0.3.x or
later (v0.5.8 included):

1. writes them, in id order, as journal frames into `journal.000000` (atomically, only if that
   file does not exist yet): audit rows keep their commit `seq`, SSH-log rows get `seq` 0; one
   row per frame;
2. appends journal rows from log records newer than the journal (as on every open);
3. takes a snapshot without the journal tables, so the rows now live only in the journal.

The count is logged as `migrated_to_journal`. A crash between steps 1 and 3 repeats steps 2–3 on
the next open without rewriting `journal.000000`.

> **Resolved (from upstream history, not the v0.5.8 source):** the v0.1.4 store defines tables
> `config hoststate tranche user credential session group node pinhole reglink key policy sshlog
> route`; v0.2.x defines exactly those plus `relay` and `relayusage`, v0.3.x the same set, and
> v0.4.0 adds `retiredcerts`, v0.5.0 `dnsrecord` and `dnssettings`; v0.5.1 to v0.5.7 add none;
> **v0.5.8 adds `tombstone`, `renewal` and `restore`** (checked against both commits). A v0.5.8
> coordinator therefore opens every earlier store. An older coordinator refuses a snapshot naming a table
> it doesn't know (`ErrCorrupt`). v0.4.0 snapshots name every table, so a store a v0.4.0
> coordinator wrote can't be downgraded without a pre-upgrade backup. v0.4.1 and later leave
> empty tables out: a v0.4.x coordinator opens a v0.5.x store while `dnsrecord` is empty and
> no `dnssettings` row exists, and v0.3.x additionally needs `retiredcerts` empty (no node
> deleted while its
> certificates were unexpired). v0.5.0 to v0.5.7 coordinators open a v0.5.8 store only while
> none of `tombstone`, `renewal` and `restore` was ever written (see the downgrade note below).
> A v0.5.0 coordinator opens a v0.5.1 to v0.5.7 store whatever
> `dnsrecord` holds (same tables; rows are checked when written, not when loaded), but
> (derived from the v0.5.0 source) it then sends override rows in maps like any record,
> adds `mesh_domain` to the search domains of every node that receives one, and can neither
> change nor delete them: its `hyperspace dns` commands append `mesh_domain` to an outside
> name, and its row checks refuse them. Delete overrides and `0.0.0.0`/`::` targets before
> rolling back to v0.5.0. A v0.1.x coordinator
> refuses a store written by v0.2.0 or later (§13.3.3), so that downgrade requires a pre-upgrade
> backup. The v0.1.0 build is untagged, so its exact table set was inferred, not checked.

**Interop note (downgrade v0.5.8 → v0.5.7, derived from the v0.5.7 store code):** a v0.5.7
coordinator refuses (`store: corrupt data`) a v0.5.8 store whose snapshot or log names
`tombstone`, `renewal` or `restore`. The snapshot leaves empty tables out, so a store in which
none of the three was ever written still opens, but in practice they are written soon after an
upgrade: every certificate renewal writes a `renewal` row (each node renews about every 3.5–4
days, 03 §7), every node deletion a `tombstone`, every restore the `restore` row, and the log
names the table as soon as any of them is committed. Rolling back therefore means restoring a
backup taken before the upgrade (with the v0.5.7 binary; a v0.5.8 backup it can't read,
§13.3.4) and redoing what changed since. A v0.5.7 coordinator that does open such a store
ignores the new node and route fields; nodes then lose the v0.5.8 renewal leniency (03 §7), and
routes stored with `compress` or `cross_origin` keep their rows but those fields go unserved.

**Interop note (downgrade to v0.2.x, derived from the v0.2.1 store code):** apart from the
tables above, a v0.2.x coordinator can open a later store directory (it ignores the new row
fields and the journal files), but it sees only the audit/SSH-log rows of log records written
since the last snapshot of the later version — the rest of the history stays in the `journal*` files, which v0.2.x
neither reads nor rotates — and it puts new audit rows back into its snapshot. Upgrading again
migrates those rows only if `journal.000000` does not exist yet; otherwise they are dropped from
the snapshot without being copied (step 1 is skipped). A v0.2.x coordinator also refuses
v0.3.x–v0.5.8 backups that carry journal frames (§13.3.4). Prefer restoring a pre-upgrade
backup.

---

## 13.6 Admin command surface (host commands)

All administration in v0.5.8 is through host commands run on the coordinator host (12
§12.3.6); the web UI has no admin pages (02). Host-shell access is the trust root (spec §3d), so
host commands need no key touch. Records that need a user as creator (pinholes, routes) are
attributed to the **first admin user in id order** (`hostUserID`, `server/hostctl/commands.go:888-897`); the
audit row names the host actor `host:<user>@<hostname>`. **Since v0.5.8** (finding #86), when the
command reaches a running server over its control socket, `<user>` is taken from the socket
peer's credentials (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS; the user name for the
uid, else `uid<N>`; `unknown` if they can't be read) and the caller name the client sent is
ignored (`server/hostctl/hostctl.go:142-148`, `server/hostctl/peercred_linux.go`); up to v0.5.7
the audit row named whoever the client said it was. Without a running server the command opens
the store directly and names the invoking user as before. Unless stated, each mutating command
is one commit with action name in parentheses.

### 13.6.1 `status`

Prints (`cmdStatus`, `server/hostctl/commands.go:910-971`): **since v0.5.8** first one
`UNHEALTHY: <problem> (<n> times since <RFC3339>)` line per coordinator problem (§13.3.5);
`store seq N`, followed (v0.5.8) by `  STORE <condition>` when the store is broken or its
snapshots fail; the classical-auth sunset (`last day <date> UTC (cutoff <RFC3339>)`, `
[default]` if defaulted, then `PASSED: …` or `<n> days left`); users without a PQ credential and
whether every admin has one; a CRITICAL line when admins would be locked out; the soonest
intermediate expiry; each active route whose review is due within 30 days; (v0.5.8) each active
route whose rules fail `CheckRules` as `route <host> is NOT SERVED: <error> (correct it with:
hyperspace route edit <host> ...)`; (v0.5.8) each active node whose keys expire within 30 days
or have expired, with the `node reauthorize` command to run; and
`<u> users, <t> tranches, <n> nodes`.

### 13.6.2 Users

- `user add <username> [-admin] [-display NAME] [-ttl 1h]` (`user.add`): insert user with
  `roles` `["admin"]` or `["member"]`, then issue a registration link (separate commit) and print
  `Registration link for <u> (valid until <RFC3339>, works once):` + the link.
- `user register-link <username> [-ttl 1h]` (`user.register-link`): new link; the user must be
  active. **Since v0.5.8** the user's older unused links are voided in the same commit (up to
  v0.5.7 they stayed valid until they expired); the same holds for `user add` and `recover`.
- `recover <admin-username> [-ttl 1h]`: same as `register-link` but refuses non-admins
  (break-glass).
- `user list`: table `USER ROLES STATUS KEYS MAY ENROLL INTO`; KEYS is `<active> (pq <n>)`.
- `user tranches <username> [+t|-t …]` (`user.tranches`): add/remove tranche names in
  `enroll_tranches`; prints `<u> may enroll into: <names>`.
- `user suspend|resume <username>` (`user.suspended` / `user.active`). Since v0.5.8 suspending
  also deletes the user's sessions and voids their unused links (§13.2.3).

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

- `node list` (`cmdNodeList`, `server/hostctl/commands.go:1031-1074`): table `NODE TRANCHE
  ADDRESS OWNER STATUS OS CLIENT NAT LAST SEEN KEYS EXPIRE ENROLLED WITH LAST KEY`. **CLIENT is
  new in v0.5.8**: the `client_version` the node last reported in a sync since the coordinator
  started (memory only), `-` for relays and for nodes not heard from since. LAST SEEN is from
  memory (relays: last usage report). Since v0.5.8 KEYS EXPIRE carries a note when 30 days or
  less remain: ` (<n> days left)`, ` (<n> days left!)` at 7 days or less, ` (<n> hours left!!)`
  at 24 h or less, ` (EXPIRED)`.
- `node quarantine|release|disable|enable <node>` (`node.status.<status>`).
- `node delete <node>` (`node.delete`, `server/hostctl/commands.go:248-273`): also deletes the
  node's `relay` and `relayusage` rows, and (since v0.4.0) records its unexpired certificates in
  `retiredcerts` (§13.2.15), so they stay in `revoked_serials` until they expire; the
  coordinator itself refuses them at once (401, 03 §2.3). Up to v0.3.x they left every
  revocation list with the row (03 §10 Open question 2). **Since v0.5.8** (`RetireNode`) it
  records all live certificates (§13.2.15), deletes the node's `renewal` row, and, for a node
  outside the relay tranche, writes a `tombstone` (§13.2.18) so relays keep denying its
  WireGuard key until the tickets it holds have expired.
- `node rename <node> <new-name>` (`node.rename`, `server/hostctl/commands.go:274-292`).
  **Since v0.5.8** (finding #49), if the name changes, all the node's live certificates are
  retired into `revoked_certs` in the same commit (fallback NotAfter now + `ca.LeafLifetime`).
  Prints `<old> is now <new>; it renews its certificate automatically`.
- `node reauthorize <node> [-days N]` (`node.reauthorize`; **new in v0.5.8**, finding #94;
  `server/hostctl/commands.go:973-1012`): sets `key_expires_at` = now + N days, default and
  maximum the tranche's key lifetime (90 days exposed, 180 otherwise; `-days` outside 1..max is
  refused). Works on relays too. Prints the new and old dates, notes a status other than
  `active`, and says whether the node's certificate expired: within 30 days it renews by itself
  on its next contact; longer ago it can't, and must be deleted and enrolled again.
- `node restrict <node> [<target>,...|none]` (`node.restrict`; **new in v0.5.8**): with no
  targets, shows the node's `restrict_scope` by name; otherwise sets it from names (`self`,
  `user:NAME`, `group:NAME`, `node:NAME`, `tranche:NAME`, resolved to ids), or clears it with
  `none` (§13.2.8; semantics in 04).
- `node transfer <node> <username>` (`node.transfer`, `server/hostctl/commands.go:334-355`): the
  new owner must be allowed in the node's tranche and (v0.5.8) own fewer than 100 nodes. New in
  v0.3.x: if the owner actually changes, the node's certificates are retired into
  `revoked_certs` (§13.2.8; v0.5.8: all live certificates, fallback NotAfter now +
  `ca.LeafLifetime`; v0.5.7: current and service certificates, now + 7 days) in the same commit.
- `node demote <node> <tranche>` (`node.demote`, `server/hostctl/commands.go:356-382`): set the
  tranche, allocate a new IPv4 address in it (§13.10, round robin, updating the tranche's
  `last_ip4`), clear `mesh_ip6`, and — new in v0.3.x — retire the node's certificates as for a
  transfer. Prints `<node> moved to <tranche> with address <ip>; it renews its certificate
  automatically`. The store refuses non-demotions and (v0.5.8) moves out of a gate tranche or of
  a route target into a non-routable tranche (§13.2.8).

Renames, transfers and demotions change the node's identity (name, owner, tranche) without
reissuing its certificate. Transfers and demotions make the node non-strict, so it learns of them
from a 409 on its next strict endpoint and renews (03 §2.3); until then its old certificate is
already listed in `revoked_serials`, so relays refuse its registrations (07/08) and zeropoint
refuses it as an upstream certificate (11).

**Renames (changed in v0.5.8).** A rename now retires the node's certificates at once, so the
current certificate is in `revoked_certs`: the coordinator answers it **409** on every call but
`/node/renew` (a retired current certificate is good for renewing only, `standing`,
`server/coord/renew.go:129-156`), and it is in `revoked_serials` for peers, relays and gates
from the next map. The node renews into the new name (03 §2.3, §7). The new FQDN appears at once
in the node's map (`self.fqdn`) and peers' DNS records. **Interop note:** up to v0.5.7 a rename
retired nothing and caused no 409: the node kept presenting a certificate whose SAN was the old
FQDN until it renewed (a v0.4.1–v0.5.7 client asks within 30 s of seeing the new name in its map;
v0.4.0 and earlier only at its scheduled renewal). Against a v0.5.8 coordinator a v0.5.7 client
gets 409 after a rename and renews as after a transfer, which it already does (03 §7.1); until
it has renewed, peers and relays that apply `revoked_serials` refuse its old certificate.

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
  but no `ssh_as` is refused (`rule <n>: ssh_forwarding needs ssh_as`), and (v0.5.8) a rule
  whose `ssh_as` is not a POSIX login name (`rule <n> ssh_as: login name …`). Replaces the whole
  policy. (A v0.2.x `policy set` rejects files containing `ssh_forwarding`.)
- `policy test <from-node> <to-node> <proto/port>`: prints `ALLOW|DENY <from> -> <to> <port>
  (step: <step>)` and the reason (04).

### 13.6.7 Routes

- `route add <label> -to NODE:PORT [-https] -access public|user|mesh [-users a,b] [-groups g]
  -paths /p,/q [-methods GET,POST] [-body-limit 1048576] [-rate R] [-jail J] [-cross-origin]
  [-compress] [-review 180d] [-gate-node NODE]` (`route.add`): scheme `http` unless `-https`;
  review = now + `-review` (`<N>d` or a duration, ≤ 180 days); gate = `-gate-node`, or the only
  gate tranche (error if there are zero or several). **Since v0.5.8** methods are upper-cased,
  `-cross-origin` and `-compress` set the new fields, and the route is refused if its rules fail
  §13.2.10. `geo` and `deny_anonymizers` cannot be set from the CLI.
- `route edit <label> [-paths …] [-methods …] [-body-limit N] [-rate …] [-jail …]
  [-cross-origin=BOOL] [-compress=BOOL]` (`route.edit`; **new in v0.5.8**): changes only the rules
  given (`""` for `-rate`, `-jail` or `-methods`: the default), checks the rules whatever the status, and prints the result.
- `route list`: `ROUTE TARGET ACCESS PATHS RULES STATUS REVIEW BY` (v0.5.8 adds RULES: methods
  joined by `+`, `rate R`, `jail J`, `cross-origin`, `compress`, or `-`; STATUS reads `not served
  (rules; see status)` for an active route whose rules fail). v0.5.7: `ROUTE TARGET ACCESS PATHS
  STATUS REVIEW BY`.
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
  segments are read only as far as `-n` needs (`server/hostctl/commands.go:518-566`). Deleted
  segments are gone.
- `backup [-dir DIR] [-keep N]`: §13.3.4 (`-keep` new in v0.5.8, default 30).

### 13.6.9 Releases

`release list`, `release publish <dir>`, `release offer <version>`: see 10. Releases live in
`<data>/releases` on disk, not in the store (no audit rows). **Since v0.5.8** publishing also
stores a gzip copy of every binary (10) and then removes published versions beyond the newest
three, never the one on offer (§13.9).

### 13.6.10 Relays and config

- `relay list`: relays sorted by priority then name: `RELAY PRIORITY STATUS SERVES ENDPOINTS DAY
  EGRESS/CAP USED REGISTRATIONS LAST SEEN` (decimal units, `unlimited` when the cap is 0).
- `relay show <name>` (v0.5.8: the key expiry carries the note of `node list` and the
  `node reauthorize` command).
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

### 13.6.11 DNS (new in v0.5.0; `server/hostctl/dns.go`)

Names (**changed in v0.5.1**, `server/hostctl/dns.go:53-78`): the argument is trimmed and
lowercased. A name written with a trailing dot, or one that is `mesh_domain` or under it, is
taken as given (without the dot). Any other name is relative to the mesh domain
(`.<mesh_domain>` is appended) when it is a single label (`grafana` →
`grafana.<mesh_domain>`) or when its last label is the name of an existing tranche
(`nas.core` → `nas.core.<mesh_domain>`); otherwise it is taken as given, which makes it an
override of an outside name (`ad.example.com`). The same rule applies to every `dns`
subcommand that takes a record name. A target is an IP literal or a node name.

**Interop note:** v0.5.0 appended `mesh_domain` to every name not already under it, so
`dns set ad.example.com …` created `ad.example.com.<mesh_domain>` there and creates an
override since v0.5.1; a record of that kind made by v0.5.0 must now be named in full. An
outside name whose last label equals a tranche name (a tranche `dev` and `example.dev`) is
taken as relative unless it is written with a trailing dot. A single label with a trailing
dot is taken as given and then fails the two-label rule of §13.2.16.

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

Source: `server/ca/kek.go`, `server/ca/ca.go:82-122`.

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
- **New in v0.5.8 (informative):** the KEK also derives secrets that must survive restarts and
  restores but are stored nowhere: `derive = HMAC-SHA256(KEK, "subspace-kek-derive-v1")`, and
  `Derive(label) = HMAC-SHA256(derive, label)` (`server/ca/kek.go:68-93`). v0.5.8 derives one,
  `"sign-in decoys"`, the key of the made-up credentials shown for unknown usernames (02).
- Backups are sealed as in §13.3.4 (`SSBK2` since v0.5.8: the AAD is `subspace-backup:2\n` plus
  the clear header, not `subspace-key:backup`).
- **Since v0.5.8** `hyperspace serve` refuses a KEK file that is not a regular file of mode 0400
  owned by the effective uid (§13.5 step 0).
- The root key is unsealed only while signing an intermediate or the coordinator's mesh TLS
  certificate (§13.8); other keys are unsealed at startup and held in memory.
- The mesh TLS private key is never sealed or stored; it exists only in memory.

A coordinator that opens an existing store or backup MUST use exactly this format; a fresh
coordinator MAY protect keys differently.

---

## 13.8 TLS and ACME serving (normative for the externally visible parts)

Source: `server/cmd/hyperspace/main.go:350-424`, `server/cmd/hyperspace/listen.go`,
`server/coord/meshtls.go`, `core/acme/*.go`. TLS requirements toward nodes (client-certificate
verification, 409 identity rules, SNI) are in 01 and 03.

- One HTTPS listener (default `:443`) serves the web UI and the node API. **TLS 1.3 only since
  v0.5.8** (up to v0.5.7: TLS ≥ 1.2; every subspace client, relay and zeropoint build negotiates
  1.3, so no upstream peer version is affected; `publicTLS`, `server/cmd/hyperspace/listen.go:51-56`;
  **interop note:** an independent client MUST negotiate TLS 1.3 with the coordinator — a TLS
  stack limited to 1.2, such as Windows SChannel before Windows 11 / Server 2022 or Android below
  API 29, fails the handshake against v0.5.8);
  ALPN `h2`, `http/1.1` (plus `acme-tls/1` when ACME is used). Client certificates are requested
  and verified per 01 (`c.TLSClientAuth`; in v0.5.8 an expired certificate within 30 days passes
  the handshake and is judged per endpoint, 03 §2.2). HTTP server
  (`publicServer`, `server/cmd/hyperspace/listen.go:32-41`): header read 10 s, idle 2 min, no
  read or write timeout (long-polls, downloads); since v0.5.8 headers at most 64 KiB and at most
  **32** concurrent HTTP/2 streams per connection (Go's default was 250). Request bodies of the
  API have their own read deadline (15 s, 03). Since v0.5.8 lines that net/http logs are written
  with control and non-UTF-8 bytes escaped.
- **Connection caps (new in v0.5.8, finding #41;** `listenPublic`,
  `server/cmd/hyperspace/listen.go:58-87`, `server/ratelimit/conn.go`**).** Each listener (HTTPS
  and the port-80 one) accepts at most `-max-conns` (default **1024**) connections at once and at
  most `-max-conns-per-client` (default **64**) from one client: an IPv4 address or an IPv6 /64;
  an IPv6 /56 gets twice that and a /48 or an IPv4 /24 four times. A connection over a cap is
  closed on arrival, before TLS; refusals are logged once a minute. TCP keep-alive probes start
  after 60 s of silence (Go default 15 s). **Interop note:** every node and relay behind one NAT
  address holds one long-poll connection (plus short calls), so a site with more than about 60
  nodes behind one public IPv4 address, or more than about 250 in one /24, needs a higher
  `-max-conns-per-client`; nodes over the cap see connection resets and back off as on any
  network error (03 §6).
- **Mesh TLS certificate (new in v0.3.x, normative):** a ClientHello with SNI
  `hyperspace.<mesh_domain>` (case-insensitive) gets the coordinator's mesh certificate; every
  other SNI gets the `control_host` certificate below (`WithMeshCertificate` wraps the ACME or
  static certificate selection; an ACME challenge hello is unaffected). Profile (01): issued
  directly by the root for the single DNS name `hyperspace.<mesh_domain>`, subject
  `CN=hyperspace.<mesh_domain>, O=subspace`, EKU serverAuth, KeyUsage digitalSignature, validity
  `now − 5 min` to `min(now + 30 days, root NotAfter)`, fresh ECDSA P-256 key held only in memory
  (`server/ca/ca.go:454-488`, `server/coord/meshtls.go:19-54`). `hyperspace serve` issues one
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
    A stored certificate is reused if it covers the name and is more than 30 days from expiry.
  - Renewal: 30 days before `NotAfter`. The manager re-checks at the renewal time but at least
    every 12 h (and at least 1 min apart); failures retry with backoff 1 min doubling to 1 h.
  - Until a certificate exists, TLS handshakes for normal clients fail (`acme: no certificate
    yet for …`).
- HTTP listener (default `:80`, only in ACME mode; `-http-listen ""` disables): serves
  `/.well-known/acme-challenge/` for HTTP-01 and answers every other request with **301** to
  `https://<control_host><request URI>`. Since v0.5.8 it has every deadline (header 5 s, read
  10 s, write 10 s, idle 30 s, headers ≤ 16 KiB; `redirectServer`,
  `server/cmd/hyperspace/listen.go:43-49`) and the same connection caps.
- `-dev`: plain HTTP on loopback, no TLS; the node API routes exist but every node call fails
  with 401 `node certificate required` (no TLS, so no client certificate); no mesh TLS
  certificate is issued at startup (the maintenance job still issues one, unused).
- `-withhold-from-old-clients` (default false; new in v0.5.8): trims reply-only peer entries for
  every pair, also where a node sends no session token (04; `server/cmd/hyperspace/main.go:263,282-285`).

---

## 13.9 Background jobs (informative except where noted)

| Job | Where | Schedule | Effect |
|---|---|---|---|
| Intermediate rotation | `coord.RunMaintenance` (`server/coord/coord.go:322-375`) | At start, then hourly | For every tranche (relay included) whose newest intermediate expires within 30 days, or that has none: sign a new 90-day intermediate (capped at root expiry; new intermediates exclude all IP SANs, 01) and insert it (`ca.rotate`, actor `hyperspace:maintenance`). **Normative:** nodes' 7-day leaf certificates are capped at the intermediate's expiry, so a coordinator MUST rotate well before expiry. |
| Mesh TLS renewal | `coord.RunMaintenance` → `EnsureMeshTLS` | At start, then hourly | Issue a new mesh TLS certificate when none exists or ≤ 10 days remain (§13.8). Failure is logged (`mesh TLS certificate renewal failed`) and retried next hour. **Normative in effect:** enrolled v0.3.x nodes and relays can reach the node API only while a valid mesh certificate is served. |
| ACME renewal | §13.8 | | |
| Relay usage persistence | on each relay sync (`server/coord/relay.go:25-33,135-160`) | | Persist the report when it is the relay's first report since this process started, when ≥ 1 h has passed since the last write, or (**changed in v0.5.6**) when its `day` or `cap_reached` differs from the relay's previous report and ≥ 1 min has passed since the last write; up to v0.5.5 such a difference was written at once (`relay.usage`; 08 §4.5). Each such write is an audited commit. **Since v0.5.8** `relayusage` is unwatched (§13.2.2), so the write no longer raises the map version or wakes any long-poll; up to v0.5.7 it woke every node and relay long-poll (03 §5.4). |
| Expiry bumps (**new in v0.5.6**) | `coord.RunExpiries` (`server/coord/coord.go:377-411`), started by `serve` next to the maintenance job (`server/cmd/hyperspace/main.go:346-347`) | at the next instant a pinhole's `expires_at`, an active route's `review_at` or an active node's `key_expires_at` passes; recomputed on every watched store change, and at least hourly | Increment the live-state counter, which raises the map version and wakes every node long-poll, so maps are built after the instant and, since v0.5.7, go out to the nodes whose map it changed (03 §5.5, §5.9; in v0.5.6 to every node). **Since v0.5.8** it also wakes every waiting relay sync and gate poll, so a key-expired node joins the relays' denylist and an ended route leaves the gate configuration at the instant (08, 11). No commit, no audit row; logs `a pinhole, route review date or node key expired; sending new maps`. **Normative:** 03 §5.5. |
| Long-poll wake-ups | node sync, relay sync, gate poll | | Node sync: wake on every store commit that changes a watched table (§13.3.1; since v0.5.8 not credentials, sessions, links, relay usage, renewal records or the restore stamp) and every increment of the live-state counter: a counted change in a node's live state (since v0.5.6 only an active node's, at most 20 at once and then one per 30 s per node, 03 §5.3) and, since v0.5.6, an expiry bump (04, 08). **Since v0.5.7** a woken node sync builds its node's map and sends it only if it differs from the map that node holds or the lease of that map is half over; otherwise it goes on waiting (03 §5.9). **Since v0.5.8** a sync is also answered when the node says it lacks the map it was last sent or some ML-KEM keys (`need_kem`), at once the first time and then at most once per `ResendEvery` = 1 min (`server/coord/nodeapi.go:269-327`, 03), and for 5 s after a start a sync that holds a map is held (§13.5). There is no timer for the lease refresh: it is decided when a sync arrives or wakes. A waiting node sync is also ended, with 429, by a newer sync of the same node (03 §5.8). Relay sync: on such store commits and (v0.5.8) expiry bumps (08 §4.4). Gate poll (v0.5.8, 11): the same, plus at half its lease; one per gate node, a newer one ends the older with 429. |
| Journal rotation | on commit | when `journal` ≥ 16 MiB | §13.3.3. |
| Session and link pruning (**new in v0.5.8**, finding #44) | `auth.RunMaintenance` (`server/auth/maintain.go:13-84`), started by `serve` (`server/cmd/hyperspace/main.go:348`) | at start, then hourly | Delete sessions past `expires_at`, classical sessions once the classical-auth cutoff has passed, and registration links that are used or expired, in commits of at most 500 rows (`auth.prune`, actor `hyperspace:maintenance`; unwatched tables, so no map wakes). Logs `pruned expired_sessions=… spent_links=…`. |
| Backups | systemd timer `hyperspace-backup.timer` (12 §12.6.3) | daily (`OnCalendar=daily`, random delay up to 1 h, `Persistent=true`) | Not in-process. Since v0.5.8 each run also deletes local backups beyond the newest 30 (§13.3.4). |
| Release pruning (**new in v0.5.8**, finding #123) | `release publish` (`pruneReleases`, `server/coord/release.go:149,153-175`) | after each publish | Remove published version directories beyond the newest three (by release order), never the one on offer (so up to four remain). Logs `removed an old release`. |
| Alerts | none in the binary | | Account-level alerting (e.g. on host access, KEK reads, backup reads) is deployment tooling (`deploy/aws/hyperspace.yaml`), not part of `hyperspace`. |

Apart from sessions and registration links (pruned hourly since v0.5.8, above) and the
`tombstone`, `renewal` and `retiredcerts` rows that their writers prune, **no** sweeper removes
expired rows: pinholes, routes past review and nodes past `key_expires_at` remain in the store
and are treated as inactive whenever they are read (`core/policy/policy.go:154-156,166,293,303`
evaluate `now` when a map is built). These time-based transitions are not commits. **Changed in v0.5.6:**
for the three that change maps (a pinhole that expires, an active route whose `review_at`
passes, an active node whose `key_expires_at` passes) the expiry job above raises the map
version at the instant, so every node whose map the instant changes gets a map built after
it (03 §5.5; v0.5.6 sent one to every node, v0.5.7 and v0.5.8 only to those, 03 §5.9). **Interop note:**
up to v0.5.5 nothing raised the version then; such a transition was reflected only in maps
built *after* the next unrelated commit or live-state change (or after a node's lease forced
`known_version: 0`, ≤ 24 h), and until then peers kept the grants of their last map. Still
without a wake-up of its own in v0.5.8: the expiry of revoked certificates (they drop out of
`revoked_serials` only in maps built later; a node is sent such a map at the next version
change, because the shorter list changes its map, or at its lease refresh, 03 §5.9) and of
tombstones. Up to v0.5.7 relay sync did not wait on expiries either, so a key-expired node
joined the denylist only at the relay's next answer (08 §4.4); since v0.5.8 an expiry bump wakes
it. A replacement coordinator MUST send new maps at the three instants
(03 §5.5) and SHOULD wake long-polls when the other deadlines pass.

**In-memory state (informative; all lost on restart):**

| State | Bounds (v0.5.8) | Where |
|---|---|---|
| Pending enrollments | 10-minute TTL; ≤ 10 unresolved per requesting address and ≤ 1000 in total, the oldest dropped when full (02 §3.5) | `server/coord/enroll.go:31-35,187-214` |
| WebAuthn ceremonies | 5-minute TTL. **Changed in v0.5.8** (finding #42): bounded per owner, not only in total: without a session 16 per client (IPv4 address or IPv6 /64), 64 per /24 or /48, 10 000 in all; with a session 8 per user. An owner at its cap loses its own oldest ceremony only if that one is older than 1 minute; otherwise the new one is refused (up to v0.5.7: ≤ 10 000 in all, the oldest evicted) (02 §6.2) | `server/auth/ceremony.go:14-42`, `server/auth/auth.go:144-150` |
| Pending SSH touch approvals | 3-minute TTL; ≤ 16 per calling node, the oldest dropped (09) | `server/coord/ssh.go:29-35,140-175` |
| Rate-limit buckets | per node: renew, host cert, service cert, SSH cert, (v0.5.6) relay sync, (v0.5.7) sync requests, gate config, release manifest and release files, and two that hold back rather than refuse: (v0.5.2) maps built on sync, which are paced, and (v0.5.6) changes of a node's live state; per address: enroll start (≤ 20 000 keys each, 03 §3.1). Web (**changed in v0.5.8**, 02 §7.6): ceremony starts and code lookups without a session per client address and the networks around it (a new address starts with 6 tokens, not the full 30; ≤ 50 000 keys per tier), and per signed-in user 30 committing calls then one per 30 s and 60 others then one per second (≤ 100 000 keys each); LRU eviction | `server/coord/limits.go:23-68,173-199`, `server/web/web.go:54-102,161-163`, `server/ratelimit/ratelimit.go` |
| Open connections (**new in v0.5.8**) | per listener: total and per client prefix (§13.8) | `server/ratelimit/conn.go` |
| Sync slots (since v0.5.7) and gate poll slots (**new in v0.5.8**) | one per node with a sync (or a gate long-poll) in progress; removed when it ends (03 §5.8, 11) | `server/coord/limits.go:73-93,165-171`, `server/coord/coord.go:70-73` |
| Sent-map records (since v0.5.7) | one per node id that was sent a map since the process started: the version, a SHA-256 digest (since v0.5.8 over the map without version, times and tickets, plus the per-relay ticket plan), the `lease_expires`, and (**new in v0.5.8**) when it was sent, whether it was a resend, the node ids of its peers (whose ML-KEM keys the node then holds) and whether keys went by hash (03 §5.9). Never removed, also not when the node is deleted; no bound other than the number of node ids | `server/coord/limits.go:96-163`, `server/coord/nodeapi.go:266,349` |
| Saved reports (**new in v0.5.8**) | per node: the digest of its last full sync report and what it said, so a later sync may send `report_hash` instead (03); lost on restart, after which a sync naming a hash gets 428 | `server/coord/coord.go:533-554` |
| Shared mesh view (**new in v0.5.8**, finding P7) | one: the store decoded once per (state sequence, live-state generation) together with the live state, ML-KEM key hashes, observations, tombstones in force and the revocation list, shared by every sync, relay sync, gate poll and SSH certificate call until either changes or an expiry instant passes | `server/coord/mesh.go:17-121` |
| Coordinator problems (**new in v0.5.8**) | one entry per kind (only `ssh-log` in v0.5.8), kept until restart (§13.3.5) | `server/coord/coord.go:182-218` |
| Verified current release (since v0.5.7) | one: the last release bundle that verified, with its version and the size and modification time of its manifest file (10 §4.1) | `server/coord/release.go:243-285` |
| Live node state | endpoints, ports, NAT, mapped, last seen, version, datapath, `ssh_host_legacy` (stored; read by nothing since v0.5.7, 09), and (**new in v0.5.8**) `instance`, the session token of the node's daemon (04) | `server/coord/coord.go:118-137` |
| Relay live state | per relay: last report, last seen, when last persisted (08) | `server/coord/relay.go:36-40` |
| Mesh TLS certificate and key | one; re-issued at start | `server/coord/meshtls.go` |
| Journal cache | newest 2048 journal entries | `server/store/journal.go:257-282` |

After a restart every rate limit is reset, every pending enrollment and touch approval is
forgotten (polls get 410), and live node state starts empty. Since v0.5.7 the records of sent
maps start empty too, so every node is sent one map on its first sync after a restart
(03 §5.9), and the current release is verified again at the first release call. Since v0.5.8
saved reports start empty too (a sync that names its report by hash gets 428 and sends it in
full), every node's `instance` and `client_version` are unknown until it syncs (`node list`
shows `-`), and for the first 5 s nodes that hold a map are held (§13.5).

**Map versions across restarts (since v0.2.1):** the network-map version is
`store state seq + live-state counter` (`server/coord/coord.go:566-573`; the state seq is new in v0.3.x,
§13.3.1). Since v0.2.1 the live-state counter starts at the process start time in Unix
milliseconds (`server/coord/coord.go:178`) instead of 0. From v0.2.1 to v0.5.6 the long poll
answered whenever the current version differed from `known_version`; since v0.5.7 it sends
a map when the node's map changed, when the coordinator has no record of the map the node
holds, which after a restart is true of every node, or when that map's lease is half over
(`server/coord/nodeapi.go:260-278`; 03 §5.4, §5.9). Either way nodes holding a pre-restart map get
the current one at once.
**Interop note:** a v0.2.0 coordinator stalled such nodes until the version caught up or their
24 h lease expired. A replacement coordinator MUST send its current map to a node that holds a
map from before its restart (answering on any version difference is one way) and SHOULD keep
versions increasing across restarts. See 03 §5.5.

---

## 13.10 Address and subnet allocation (normative in effect)

- **Tranche subnet** (`db.FreeSubnet4`, `server/db/db.go:974-1010`): without `-subnet`, the first /16 inside
  the mesh IPv4 prefix (scanning upward from its base address in /16 steps) that overlaps no
  existing tranche's `subnet4`. Fails if the mesh prefix is smaller than /16. An explicit subnet
  must be a canonical IPv4 prefix inside `mesh_cidr` that overlaps no other tranche.
- **Node IPv4** (`coord.AllocIP4`, `server/coord/coord.go:446-489`; changed in v0.3.x, upstream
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
  next node gets `10.96.0.3`, not `.0.2` (`server/coord/limits_test.go:277-303`). Used at enrollment
  approval and by `node demote`. The relay tranche has no addresses. (v0.2.x always took the
  lowest free address, reusing freed addresses at once.)
- **IPv6**: not allocated in v0.5.8 (`mesh_ip6` stays empty; `subnet6` is never set).

---

## 13.11 Host `.env` (normative for a drop-in coordinator host)

Source: `core/dotenv/dotenv.go`, `server/hostenv/hostenv.go`, `server/db/init.go:42-73`.

Path: `-env`, default `/etc/hyperspace/.env`. A missing file means all defaults. **Since v0.5.8**
`hyperspace serve` refuses to start on an existing `.env` that is not a regular file owned by root
or the service user, or that group or others can write (§13.5 step 0).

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

## 13.12 Docs vs code (v0.5.8)

- Note: docs/spec.md §3 lists `user delete` (blocked while nodes exist), groups, `tranche
  edit|delete`, `user key list|revoke`; v0.5.8 has none of these commands (§13.6).
- Note: docs/spec.md §3 says the credential `pq` flag is derived from `cose_alg`; v0.5.8 accepts
  no PQ algorithm, so every credential and session is classical. Its sunset step says classical
  credential rows get `status=retired`; v0.5.8 never sets that status (§13.2.4).
- Note: docs/spec.md §0 says `.env` is re-read on SIGHUP; v0.5.8 reads it only at startup.
- Note: docs/spec.md §3d says intermediates rotate "about 30 days before expiry"; v0.5.8 checks
  hourly and rotates when under 30 days remain.
- Note: docs/spec.md §3 data model lists `last_seen` and node `datapath` updates on check-in;
  v0.5.8 keeps last-seen and check-in values in memory only. (`restrict_scope`, which up to
  v0.5.7 was stored and ignored, has an effect since v0.5.8, §13.2.8.)
- Note: docs/spec.md §3a/§5 says mutating admin commands need step-up; v0.5.8 host commands
  don't.
- Note: docs/spec.md §3 (storage) says "the newest 16 rotated files are kept" and that older
  stores move their audit rows to `journal.000000`; v0.5.8 also moves SSH-log rows there, and
  `journal.000000` counts as a rotated file, so it is deleted once 16 newer segments exist.
- Note: docs/spec.md §3 (storage) says backup = snapshot + "the newest 64 MiB of the journal";
  v0.5.8 includes whole files only (the current file always, then rotated files while the total
  stays ≤ 64 MiB).
- Note: docs/spec.md §10 says "a v0.5.7 coordinator refuses a store written by v0.5.8 (new
  tables)". In the code it refuses one whose snapshot or log names `tombstone`, `renewal` or
  `restore`; snapshots leave empty tables out, so a v0.5.8 store in which none of them was ever
  written still opens. In practice the first certificate renewal writes `renewal` (§13.5).
- Note: docs/spec.md §10 says `hyperspace backup` keeps the newest 30 backups in its directory;
  only files named `hyperspace-*.ssbk` are counted or removed, so other files there are left
  alone (§13.3.4).
- Note: docs/spec.md §3e says the coordinator warns about a route's review 30, 7 and 1 days
  ahead; `hyperspace status` lists active routes whose review is due within 30 days, with no
  escalation at 7 or 1 days (that escalation exists for node key expiry since v0.5.8, §13.6.1).

## 13.13 Open questions

- `credential.status = retired` and `flagged` have no clearing or retirement path in v0.5.8; a
  replacement may add one without affecting interop.
- `scripts/release.sh` takes the version as its argument, defaulting to `git describe --tags
  --always --dirty` (`scripts/release.sh:10`). v0.5.8 is the first tagged release since
  `v0.1.4` (tag `v0.5.8` on f90ed2f; v0.5.2–v0.5.7 were built with the version given
  explicitly). The version string is expected to look like `v0.5.8`; the coordinator refuses or
  blanks malformed versions reported by nodes (02 §3.4, 03 §5.3) but otherwise enforces no
  format beyond what 10 describes (since v0.5.8 `release.Order` also places
  `vX.Y.Z-N-g<commit>` builds, 10).
- The journal is not fsynced per commit; its durability rests on the log until the next
  snapshot. A replacement that keeps the audit trail elsewhere needs an equivalent guarantee
  (the audit trail is normative per spec §3), but the exact mechanism is not.
- `node.renew.used` (the first call with a renewed certificate) commits to the watched `node`
  table, so it wakes every waiting node sync; each builds its map, finds it unchanged and goes
  on waiting (03 §5.9). Harmless, but one extra map build per waiting node per renewal.
