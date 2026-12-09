<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 13. Coordinator internals

Release: **v0.6.0-next** (upstream commit `fded081`, branch `next`, no tag). Citations are `path:LINE`
relative to commit `fded081` (branch `next`). Copyright (c) 2026, Mirae Research.

The coordinator binary is **`master`** (it was `hyperspace` up to v0.5.x): host commands are
`master …`, the service is `master`, data lives in `/var/lib/master`, settings in
`/etc/master/.env`, variables are `MASTER_*`. The gate is **`midway`** (was `zeropoint`).

This document describes what a from-scratch coordinator (`master` replacement) must
reproduce *behind* its network interfaces: the data model and its rules, store semantics that
show up externally (including the audit/SSH-log journal), initialization and migrations, host
settings, the admin command surface, TLS/ACME and mesh-TLS serving, key encryption at rest,
in-memory limits, background jobs and address allocation. The wire
protocols are in 02–11; the PKI profiles in 01; policy and network maps in 04.

## 13.0 Normative scope

| Label | Meaning |
|---|---|
| **Normative** | A coordinator MUST behave this way for v0.6.0-next clients, relays and midway to work and for the mesh to keep its security properties (e.g. validation rules, tranche ceilings, relay tranche shape, key lifetimes nodes rely on). |
| **Normative (data-compat)** | Required only for a coordinator that must open an existing v0.6.0-next store directory or restore a v0.6.0-next backup (same root CA and coordinator identity, so nodes need not re-enroll). |
| **Informative** | How v0.6.0-next is built; a replacement MAY differ. |

**No compatibility with v0.5.x stores.** The store and backup *formats* are unchanged from v0.5.12,
but `master` cannot use a v0.5.x store or backup: its `coordinator-identity` key is sealed as an
Ed25519 seed, which `master` can't parse as a suite-tagged key, so opening the store fails (§13.5).
The live next network was initialized fresh (`master init`); every node enrolled again.

A coordinator that is initialized fresh does not need the store or backup formats, but it
does need every validation and cross-row rule in §13.2, because clients and relays assume
them (e.g. relays never appear as peers; node names are unique mesh-wide; a node's keys never
change).

---

## 13.1 Deployment configuration (normative)

Source: `core/validate/validate.go`, `master/db/db.go:256-312`.

The deployment variables are stored in one row (table `config`, id `deployment`):

| JSON name | Type | Meaning |
|---|---|---|
| `id` | string | Always `"deployment"`. |
| `control_host` | string | Public host name of the control server. |
| `webauthn_rp_id` | string | WebAuthn RP ID. |
| `mesh_domain` | string | Mesh DNS suffix. |
| `mesh_cidr` | array of prefix strings | Exactly one IPv4 prefix and at most one IPv6 prefix. |
| `gate_domain` | string | Public zone for gate (midway) routes. |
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

Immutability (`master/db/db.go:299-311`): once written, every field except `relay_domain` is fixed.
`master config set relay_domain` is the only change path (§13.6.10).

> Note: docs/spec.md §0 describes `config set` for the other variables and a dual-RP-ID window.
> v0.6.0-next refuses any change except `relay_domain`.

---

## 13.2 Data model (normative)

Source: `core/model/model.go`, `master/db/db.go`, `master/ca/ca.go:74-84`,
`master/store/schema.go:464-491`.

All rows are stored as Go `encoding/json` of the types below; unknown fields in stored rows
are ignored on load (`json.Unmarshal`). Times are `time.Time` (RFC 3339 with nanoseconds,
UTC as written by the store clock). `[]byte` is standard base64. `netip.Prefix`/`netip.Addr`
are text forms; an `omitzero` address or prefix is omitted when invalid/zero.

### 13.2.1 Identifiers and name rules

- **Row ids** (`db.NewID`, `master/db/db.go:276-283`): 16 random bytes, base32 standard alphabet, no
  padding, lowercased: 26 characters `[a-z2-7]`. Fixed ids: `deployment` (config), `host`
  (hoststate), `policy` (policy). Relay and relay-usage rows use the node id. Registration links
  use the hex SHA-256 of their token. Audit rows use the sequence number formatted `%020d`;
  SSH-log rows a random request id.
  Store ids must be non-empty and contain no `NUL` or `/` (`Put`, `master/store/schema.go`).
- **Label** (`validate.Label`): 1–63 bytes of `a-z`, `0-9`, `-`, no leading or trailing `-`,
  and not reserved. Used for node, tranche, route host and group names (and relay names in
  `relay enroll`).
- **Reserved labels** (`core/validate/validate.go:18`): `www`, `api`, `relay`, `_acme-challenge`, `_zp`,
  `master`, `subspace`, `zeropoint`, `localhost` (case-insensitive; `hyperspace` is no longer reserved,
  and `midway` is not). Only the built-in relay tranche may
  be named `relay` (its validation skips `Label`).
- **Node names** (`validate.NodeName`): a new node name is a Label that is not one of
  `wpad`, `isatap`, `autodiscover`, `autoconfig`, `local`, `localdomain`, `broadcasthost`,
  `ip6-localhost`, `ip6-loopback`, `ip6-localnet`, `ip6-allnodes`, `ip6-allrouters`, and not a
  tranche's name (§13.2.8); a new tranche's name is not a node's (§13.2.7).
- **Domain** (`validate.Domain`): 1–253 characters, at least two labels separated by `.`, each
  label either a valid Label or a reserved one. No trailing dot.
- **Username** (`core/model/model.go:97-111`): 1–32 bytes, first `a-z`, rest `a-z0-9-._`. Usernames are also
  SSH principals.

### 13.2.2 Tables

| Table | Row type | Id | Unique keys | Foreign keys (all ON DELETE RESTRICT) | Notes |
|---|---|---|---|---|---|
| `config` | ConfigRow | `deployment` | | | §13.1 |
| `hoststate` | HostStateRow | `host` | | | §13.11 |
| `tranche` | Tranche | NewID | `name` | | |
| `user` | User | NewID | `username` | `enroll_tranches` → tranche | |
| `credential` | Credential | NewID | `rp_id + " " + base64url-raw(credential_id)` | `user_id` → user | unwatched |
| `session` | Session | hex SHA-256 of the session token | | `user_id` → user, `credential_id` → credential | unwatched |
| `group` | Group | NewID | `name` | `members` → user | |
| `node` | Node | NewID | `name`, `mesh_ip4` (when valid), `mesh_ip6` (when valid), `wg_pubkey` | `owner_user_id` → user, `tranche_id` → tranche | |
| `pinhole` | Pinhole | NewID | | from_node, from_tranche, to_node, created_by | |
| `route` | Route | NewID | `host` | gate_node, gate_tranche, target_node, created_by, allowed_users, allowed_groups | |
| `reglink` | RegistrationLink | hex SHA-256 of token | | `user_id` → user | audit redacted; unwatched |
| `key` | ca.Key | NewID | | `tranche_id` → tranche | immutable; audit redacted |
| `policy` | PolicyRow | `policy` | | every user/group/node/tranche id the rules name | |
| `sshlog` | SSHLogRow | request id | | none | **journal table** (§13.3.3): append-only, not in memory or snapshots |
| `relay` | Relay | node id | | `node_id` → node, `serves` → tranche | |
| `relayusage` | RelayUsageRow | node id | | none | unwatched |
| `retiredcerts` | RetiredCertRow | certificate serial (hex) | | none | §13.2.15 |
| `tombstone` | TombstoneRow | node id | | none | §13.2.18 |
| `renewal` | RenewalRow | node id | | none | §13.2.19; unwatched; audit redacted |
| `restore` | RestoreRow | `restore` | | none | §13.2.20; unwatched |
| `dnsrecord` | model.DNSRecord | lowercase FQDN | | `nodes` → node, `tranches` → tranche | §13.2.16 |
| `dnssettings` | DNSSettingsRow | `dns` | | none | §13.2.17 |
| `audit` | AuditEntry | `%020d` seq | | | **journal table**, written only by the store |

The table set is the same as in v0.5.12. New row fields in v0.6.0-next: `user.roles` takes the four
roles of §13.2.3, `credential.kind` (§13.2.4) and `node.exit_users` (§13.2.8); `node.mlkem_static_pubkey`
is 1701 bytes and the `coordinator-identity` key is a suite key (§13.2.13). Journal tables can have no
unique keys, foreign keys or row checks (`master/store/schema.go:116-120`).

**Unwatched tables (`master/store/schema.go:67-77`, `master/db/db.go:342-350`).** A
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
| `roles` | array of one of `superadmin` \| `admin` \| `user` \| `service` | **Exactly one** element (`roles %q: want exactly one of superadmin, admin, user, service`, `core/model/model.go:31-52,74-76`). `member` is gone. |
| `enroll_tranches` | array of tranche ids, omitempty | Tranches the user may enroll nodes into; no duplicates or empty ids. |
| `created_at` | time | |

**Roles** (`core/model/model.go:31-52,80-95`; rules in `master/identity/identity.go`), most powerful
first: `superadmin` (rank 3), `admin` (2), `user` (1), `service` (0). `AtLeast(r)` is true when the
user's rank is at least `r`'s, except that a `service` account is at least `service` only. What each
role means at `fded081`:

- **superadmin**: everything an admin may; the first user (`master init`) is one. Its nodes'
  owner may SSH to every node as any login without a policy grant and without a touch when the
  source node is in a level-0 tranche that is neither exposed nor a gate
  (`core/policy/policy.go:362-372`; 04, 09). With
  attestation roots configured (§13.8, `-attestation-roots`), a superadmin registers and signs
  in with **hardware** keys only (§13.2.4).
- **admin**: approves relay enrollments, is accepted by `recover` (§13.6.2), is counted by the
  classical-auth sunset check (§13.5). With attestation roots configured, also hardware keys
  only (`identity.Settings.AdminPasskeys` would allow passkeys; nothing sets it at `fded081`).
- **user**: an ordinary person; signs in with any key that verifies.
- **service**: a service account. It never signs in: no registration link can be issued for it
  (`"<u>" is a service account: service accounts never sign in`), an existing link for it is
  invalid, and an assertion by one of its keys fails sign-in (`master/auth/auth.go:178-186,234,650`).
  Its nodes can't use an exit node and it can't be named in `node exit` (§13.2.8, §13.6.4).

`master/identity` also defines the role-change rules (`CheckRoleChange`,
`master/identity/identity.go:205-237`): a change that makes, unmakes or removes a superadmin
needs two distinct superadmins' approvals once two exist (the target's own touch never counts),
any change about an admin needs superadmin approval, and the last superadmin can't be demoted or
removed. **At `fded081` nothing calls these rules:** there is no role-change or user-delete
command, a role is set only by `master user add -role` (§13.6.2), and `master user suspend` will
suspend the last superadmin.

Cross-row (`checkUser`, `master/db/db.go:715-736`): the service user `svc-relay` must have roles exactly
`["user"]` (not `service`; error text `svc-relay is a service user: member only, never admin`); a
tranche in `enroll_tranches` must be the relay tranche if and only if the user is `svc-relay`.

Transitions: `active` ⇄ `suspended` (host `user suspend`/`user resume`). There is no delete.
A suspended user's nodes are inactive (§13.2.8), and the user cannot get a registration link.
Suspending a user deletes the user's sessions and marks the user's unused
registration links used, in the same commit, so resuming revives neither
(`master/hostctl/commands.go:959-965`, `master/auth/auth.go:195-220`).

One user owns at most **100** nodes (`model.MaxNodesPerUser`, `core/model/model.go:355-356`): the store refuses a node insert or a change of owner that would leave the new owner
with more (`user "<u>" already owns 100 nodes, the most one user may; delete one first`,
`master/db/db.go:876-884`). Relays count against `svc-relay` the same way.

`svc-relay` (`db.RelayServiceUser`): created on demand when an admin approves the first relay
enrollment (`master/coord/relay.go:141-159`), with display name `relay service user (no sign-in)`,
`["user"]`, `enroll_tranches` = [relay tranche]. It can never hold credentials or
registration links (`master/db/db.go:360-363,454-457`).

### 13.2.4 `credential`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `user_id` | string | Required. |
| `rp_id` | string | A Domain, or exactly `localhost` (dev mode). |
| `credential_id` | bytes | 1–1023 bytes. |
| `cose_alg` | int | `-7` (ES256) or `-8` (EdDSA); no PQ algorithm is accepted in v0.6.0-next (`IsPQAlg` is always false). |
| `public_key` | bytes | COSE_Key, non-empty. |
| `aaguid` | bytes, omitempty | Empty or 16 bytes. |
| `kind` | `hardware` \| `passkey`, omitempty | **New.** Set at registration only while `master serve` runs with `-attestation-roots`: `hardware` when the attestation chains to a configured root, the key's backup-eligible flag (BE) is clear and its AAGUID is on the `-allowed-aaguids` list; `passkey` otherwise (`identity.Classify`, `master/identity/identity.go:83-89`; `master/auth/auth.go:424-432`). Empty when no roots are configured. Not validated. |
| `sign_count` | uint32 | |
| `nickname` | string, omitempty | ≤ 64 runes, no control characters, U+2028/U+2029 (`CleanNickname`). |
| `status` | `active` \| `retired` \| `removed` | |
| `position` | int, omitempty | ≥ 0; display order. |
| `flagged` | string, omitempty | Reason a credential is suspect (set when the signature counter fails to increase); a flagged credential can't sign in. |
| `created_at` | time | |
| `last_used_at` | time, omitzero | |

Cross-row: `user_id`, `rp_id`, `credential_id`, `cose_alg`, `public_key` are immutable;
`removed` is final. Display label: nickname, else `key-` + first 6 characters of the id.

Transitions: `active` → `removed` (owner removes the key on the web page with a touch bound to that
removal, 02; its sessions are deleted in the same commit; or `master user reset-keys`, §13.6.2).
`retired` exists in the schema but v0.6.0-next never sets it: the classical-auth sunset is enforced at
sign-in time instead (§13.11). There is no command to clear `flagged`.

**Key kind at sign-in** (`keyAllowed`, `master/auth/auth.go:451-456,650-654`): while attestation roots
are configured, a sign-in (or step-up) assertion fails unless `identity.SignInAllowed(role, kind)`
holds: superadmins need `kind = hardware`, admins too, users and any kind pass, service accounts
never. A key with an empty `kind` (registered while no roots were configured) therefore no longer
signs in a superadmin or admin once roots are configured. **Interop note:** with
`-attestation-roots` but no `-allowed-aaguids`, `Classify` finds no AAGUID on the (empty) list and
every new key is a `passkey`, so no superadmin or admin can register or sign in at all.

### 13.2.5 `session`

| Field | Type | Rules |
|---|---|---|
| `id` | string | Hex SHA-256 of the cookie token (the token itself is never stored). |
| `user_id`, `credential_id` | string | The credential must belong to the user. |
| `auth_class` | `classical` \| `pq` | Must equal the credential's class. |
| `issued_at`, `expires_at` | time | `expires_at` > `issued_at`. Lifetime 12 h, cut to the classical-auth cutoff for classical sessions (`master/auth/auth.go:586-591`). |

Sessions are deleted on logout, on key removal, by `user reset-keys` and when their user is
suspended. A maintenance job deletes sessions past `expires_at`, and classical sessions once
the classical-auth cutoff has passed (§13.9); until it runs they are rejected when used.

### 13.2.6 `group`

`id`, `name` (Label, unique), `members` (user ids, no duplicates). v0.6.0-next has no command that
creates or edits groups; groups can only exist in a store written by other tooling.

### 13.2.7 `tranche`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `name` | string | Label (relay tranche: exactly `relay`); unique; immutable. A new tranche can't take a node's name (`a node is named "<n>"; a tranche can't take a node's name`, `master/db/db.go:802-809`). |
| `level` | int | 0–1000; 0 = most trusted; immutable. |
| `exposed` | bool | Forced true for gate tranches at creation. |
| `routable` | bool | Never true at level 0. |
| `gate` | bool, omitempty | Gate ⇒ exposed and not routable; immutable. |
| `relay` | bool, omitempty | The built-in relay tranche; immutable. |
| `description` | string, omitempty | |
| `subnet4` | prefix (always serialized; `""` when invalid) | Non-relay: canonical IPv4 prefix inside `mesh_cidr`, not overlapping another tranche's. Relay: must be invalid (empty). Immutable. |
| `subnet6` | prefix, omitzero | Optional canonical IPv6 prefix inside `mesh_cidr`, non-overlapping. Immutable. v0.6.0-next never sets it. |
| `created_at` | time | |
| `last_ip4` | addr, omitzero | The address handed out last in this tranche: the allocation cursor of §13.10. Written by the coordinator in the same commit as an enrollment or demotion that allocates an address (so `node.enroll` and `node.demote` audit rows also list a `tranche` change). Absent on older rows and on the relay tranche. Not validated. |

Relay tranche shape (`core/model/model.go:312-323`): name `relay`, `exposed:true`, `routable:false`,
`gate:false`, no subnets; created with level 1000 (`coord.RelayTrancheLevel`) and description
`built-in: relays (docs/relay.md)`. One per mesh (enforced by the unique name).

Obsolete field: rows written before relays existed may carry `may_relay_for`; it is ignored on
load and dropped on the next write (`core/model/model.go:306-308`).

There is no tranche delete or edit command in v0.6.0-next; only `last_ip4` ever changes.

### 13.2.8 `node`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `owner_user_id` | string | Required. |
| `tranche_id` | string | Required. |
| `name` | string | Label; unique mesh-wide. |
| `mesh_ip4` | addr, omitzero | Non-relay: a host address inside the tranche's `subnet4`, not the network address; unique. Relay: absent. |
| `mesh_ip6` | addr, omitzero | Optional, inside `subnet6`; unique. Never assigned in v0.6.0-next. |
| `os`, `arch`, `client_version` | string, omitempty | As reported at enrollment (not updated afterwards; live values are kept in memory). |
| `datapath` | `""` \| `kernel` \| `userspace`, omitempty | Relays (which report `relay`) are stored with `""`. |
| `wg_pubkey` | bytes | Exactly 32 bytes; unique; immutable. |
| `mlkem_static_pubkey` | bytes | The node's static keyx public key under sx1 (06 §2.4): exactly **1701** bytes (`model.KEMPublicKeySize = 1568 + 133`, ML-KEM-1024 encapsulation key ‖ P-521 uncompressed point, untagged; `core/model/model.go:493-496,514-515`); immutable. The name is kept from v0.5.x. Enrollment checks it with `keyx.ValidPublic` (`bad static KEM public key`, 02). Relays have one too. |
| `node_cert_serial` | string, omitempty | Lowercase hex (`big.Int.Text(16)`) serial of the last issued node certificate. |
| `node_cert_not_after` | time, omitzero | NotAfter of that certificate (written at enrollment and renewal). |
| `prev_cert_serial` | string, omitempty | Serial of the certificate the last renewal was asked with (normally the one `node_cert_serial` replaced). |
| `prev_cert_not_after` | time, omitzero | NotAfter of that certificate. |
| `prev_cert_until` | time, omitzero | Until this instant the previous certificate authenticates the node on every call like the current one; afterwards it is good for renewing only (03 §7). Set at renewal to the previous certificate's NotAfter (zero if that certificate named another owner, tranche or name, was retired or had expired), and cut to now + 1 min when the node is first seen using the new certificate (commit `node.renew.used`). |
| `node_certs` | array of IssuedCert, omitempty | Every unexpired node certificate issued to the node, the current one included (written at enrollment and at each renewal), so that all of them are revoked with the node. A renewal is refused while 12 are on record. |
| `service_certs` | array of IssuedCert, omitempty | Unexpired service certificates issued to the node (03 §8), at most 64 after pruning. |
| `revoked_certs` | array of IssuedCert, omitempty | Certificates of this node retired before expiry: every unexpired node certificate on record and its service certificates at the time of a `node transfer`, a `node demote`, a `node rename` or a renewal into another owner, tranche or name (03 §7). |
| `restrict_scope` | string, omitempty | Comma-separated policy targets by id — `self`, `user:<id>`, `group:<id>`, `node:<id>`, `tranche:<id>`; entries are trimmed; anything else (including `*`) is refused. The node may open connections only to nodes one of the targets matches (04). Only the empty string is "no restriction". Set with `node restrict` (§13.6.4). A restricted node can't use an exit node. |
| `exit_users` | array of user ids, omitempty | **New.** Non-empty makes the node an **exit node** for the nodes of these users (`core/model/model.go:399-405`). Each id non-empty and listed once (`exit_users: empty or repeated user id "<id>"`, `core/model/model.go:535-539`); **not** a foreign key and not checked against the user table by the store (a deleted id simply matches nobody; users are never deleted). Set only by `node exit` (§13.6.4), which allows it on a node whose recorded `os` is `linux` or empty and refuses service accounts. How maps carry it (`self.exit`, `exit_clients`, peers with `exit: true`) is in 04; a node B may use exit E (`MayUseExit`, `core/policy/policy.go:152-171`) when E's `exit_users` lists B's owner, B ≠ E, B has no `restrict_scope`, both are active (below), B is in neither a gate nor the relay tranche, E is not in the relay tranche, and B's owner is not a `service` account. |
| `key_expires_at` | time | Required. Enrollment time + 90 days (exposed tranche) or + 180 days (`KeyLifetime`, `master/coord/netmap.go:504-511`). `node reauthorize` moves it (§13.6.4); nothing else does. |
| `last_seen` | time, omitzero | Not written by v0.6.0-next (last-seen is kept in memory). |
| `status` | `active` \| `disabled` \| `quarantined` | |
| `created_at` | time | |
| `enroll_credential_id` | string, omitempty | Key that approved enrollment; immutable once set. Plain id, not a foreign key. |
| `last_credential_id`, `last_credential_at` | string / time, omitempty / omitzero | Latest key approval (enrollment, touch-approved SSH). |

`IssuedCert` (`core/model/model.go:420-424`): `{"serial": <lowercase hex, as in
revoked_serials>, "not_after": <time>}`. Entries of `node_certs`, `service_certs` and
`revoked_certs` whose `not_after` has passed are dropped (`PruneCerts`,
`core/model/model.go:431-449`) whenever the coordinator next writes the node for a renewal, a
service certificate, a rename, a transfer or a demotion; until then they stay in the row but are
no longer listed as revoked. `PruneCerts` also clears the three `prev_cert_*` fields once
`prev_cert_not_after` + 30 days (`model.RenewGrace`, `core/model/model.go:426-429`) has passed.

The node's **live certificates** (`LiveCerts`, `core/model/model.go:452-477`) are the
unexpired ones among: `node_cert_serial` (`not_after` from `node_cert_not_after`, else a supplied
fallback: the presented leaf's NotAfter on renewal, now + 7 days elsewhere), `prev_cert_serial`,
every `node_certs` entry and every `service_certs` entry; duplicates by serial removed. Retiring
(`RetireCerts`, `core/model/model.go:479-492`) appends every live certificate not already listed
to `revoked_certs` and empties `service_certs`. No check validates these fields.

These fields feed the revocation list sent in maps, gate configs and relay syncs
(`revokedSerials`, `master/coord/netmap.go:524-558`). A coordinator MUST list: for every node
that is **not active**, all of its live certificates; for every node, its unexpired `revoked_certs`;
and every unexpired row of `retiredcerts` (§13.2.15); sorted, duplicates removed.

Cross-row (`checkNode`, `master/db/db.go:830-924`):
- A **new name** (insert, or `node rename`) must pass `validate.NodeName`: not one of
  `wpad`, `isatap`, `autodiscover`, `autoconfig`, `local`, `localdomain`, `broadcasthost`,
  `ip6-localhost`, `ip6-loopback`, `ip6-localnet`, `ip6-allnodes`, `ip6-allrouters`
  (`core/validate/validate.go:23-43`), and must not be any tranche's name (`node name "<n>" is
  a tranche's name`; `master/db/db.go:835-844`). Nodes that already hold such a name keep it.
  Enrollment checks the reserved names at start and the tranche names at approval itself
  (02 §3.4, §5.3), and also refuses a WireGuard or static KEM key another node holds; the store
  holds only `wg_pubkey` unique.
- Relay-tranche nodes have no mesh address; other nodes need a valid one as above.
- A node is in the relay tranche if and only if its owner is `svc-relay`.
- When the owner changes (or on insert), the owner's `enroll_tranches` must contain the node's
  tranche. (So `node transfer` requires the new owner to be allowed in that tranche.) The new
  owner must then own at most 100 nodes (§13.2.3).
- Keys (`wg_pubkey`, `mlkem_static_pubkey`) never change; new keys mean a new node.
- Tranche change is allowed only toward a strictly higher level (less trusted), never into or
  out of the relay tranche, never into a gate tranche, and never **out of** a gate
  tranche (`nodes can't be moved out of a gate tranche; delete the node and enroll it fresh`).
- A node that is some route's target can't be moved to a tranche routes may not
  target (not routable, level 0, gate or relay): `route "<host>" publishes "<node>", and tranche
  "<t>" is not routable: delete the route first`.

**Active** (`core/policy/policy.go:144-150,173-177`): `status == active` AND now < `key_expires_at` AND
the owner exists and is `active`. Only active nodes appear in network maps, get certificates
renewed, and may call the relay and gate APIs (04).

Transitions: `active` ⇄ `quarantined` (`node quarantine` / `node release`), `active` ⇄
`disabled` (`node disable` / `node enable`); any status can be set from any other by these
commands. `node delete` removes the row (blocked while a pinhole, route, DNS record or policy
rule refers to it); its unexpired certificates move to `retiredcerts` and stay on
the revocation list until they expire (§13.2.15), and its WireGuard key is kept in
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

Cross-row (`checkPinhole`, `master/db/db.go:929-965`): neither end in the relay tranche; source not in a
gate tranche; source tranche level must be **greater** than the destination's (a pinhole is only
for opening "uphill"; downhill is already allowed). Expired pinholes stay in the store and are
ignored by policy evaluation (04). The coordinator sends new maps at the instant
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
| `methods` | array, omitempty | Checked on active routes: each is one of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, compared case-insensitively (`route add`/`route edit` store them upper-cased). |
| `body_limit` | int64, omitempty | ≥ 0. |
| `rate` | string, omitempty | Checked on active routes: empty (midway's default) or `N/s`, `N/m`, `N/h` with N a plain decimal number > 0 (digits and at most one point; no sign, exponent, `Inf` or `NaN`). |
| `jail` | string, omitempty | Checked on active routes: empty or `N/D`, N a whole number > 0 (digits only), D a Go duration > 0 (e.g. `20/10m`, `5/24h`). |
| `geo` | string, omitempty | Not validated by the coordinator; passed to midway (11). |
| `deny_anonymizers` | bool, omitempty | |
| `cross_origin` | bool, omitempty | Lets other sites' pages send state-changing requests and WebSocket upgrades to a `user` or `mesh` route (11). |
| `compress` | bool, omitempty | midway gzips compressible responses (11). Refused unless `access` is `public`. |
| `review_at` | time | 0 < `review_at − max(created_at, renewed_at)` ≤ 180 days; must be in the future when an active route's review date or status changes. |
| `created_by` | user id | |
| `created_at`, `renewed_at` (omitzero) | time | |
| `status` | `active` \| `disabled` | |

The `rate`, `jail` and `methods` checks (`Route.CheckRules`, `core/model/model.go:733-797`) are
part of row validation only while `status == active`, so a route stored with
a rule that doesn't parse can still be disabled, and must be corrected (`route edit`) before it
can be enabled or otherwise rewritten.

A route is served only while `status == active`, now < `review_at`, its rules pass `CheckRules`
(a stored route whose rate, jail or methods don't parse is **left out of the gate
configuration**, and `status` and `route list` say so) and the target node is active
(`master/coord/gate.go:149-166`). The gate configuration carries `compress` only for `public`
routes, whatever the row says (`master/coord/gate.go:171-173`). A route counts
as a grant only from a node in a gate tranche (04). `route add` refuses target port 22 (§13.6.7).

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
(`master/coord/enroll.go:656-659`). Becomes `active` automatically when one `relay set` call gives it
both `--priority` and endpoints while it is still in that fresh state (disabled, no endpoints);
endpoints set without `--priority` end the fresh state and leave it disabled
(`master/hostctl/relay.go:232-257`). Later `relay disable` /
`relay enable` toggle it (enable needs endpoints).

RelayUsageRow (id = node id): `node_id`, `report` (the relay's last `RelaySyncRequest`, 08),
`at` (time). No foreign keys. Unwatched (§13.2.2).

### 13.2.12 `reglink`

`id` (hex SHA-256 of the token), `user_id`, `created_at`, `expires_at` (must be after
`created_at`), `used_at` (omitzero). Once written, only `used_at` may be set, once. The token is
32 random bytes, base64url without padding; the link is `<origin>/register/<token>`
(`master/auth/auth.go:164-194`). Lifetime default 1 h, at most 7 days. No link is issued for a
`service` account, and a link whose user is now a `service` account is invalid (§13.2.3). Audit rows
show only `{user_id, expires_at, used}`. Issuing a link marks the user's older unused
links used in the same commit (`voidLinks`, `master/auth/auth.go:195-205`), so at most one link
per user is valid; suspending the user and `user reset-keys` do the same (§13.2.3, §13.6.2); and used
or expired links are deleted by the hourly maintenance job (§13.9). Unwatched (§13.2.2).

### 13.2.13 `key` (CA and signing keys)

| Field | Type | Meaning |
|---|---|---|
| `id` | string | NewID; also the AEAD associated-data name (§13.7). |
| `purpose` | string | `root`, `intermediate`, `ssh-user-ca`, `ssh-host-ca`, `coordinator-identity`, `route-assertion`, `relay-ticket`. |
| `tranche_id` | string, omitempty | Required for `intermediate`, `ssh-user-ca`, `ssh-host-ca`. |
| `cert` | bytes, omitempty | DER certificate (X.509 keys). |
| `public_key` | bytes | PKIX DER SubjectPublicKeyInfo (X.509 keys), 32-byte raw Ed25519 (SSH CAs, route-assertion, relay-ticket), or for `coordinator-identity` the **suite-tagged** sx1 signature public key: 2-byte big-endian suite id `0x0001` ‖ P-521 uncompressed point (133) ‖ ML-DSA-87 public key (2592) = 2727 bytes (06 §2.1, §2.5). This is the key nodes pin (`EnrollResult.coordinator_key`, 02) and the one maps are verified with (03). |
| `sealed` | bytes | KEK-sealed private key (§13.7). |
| `not_before`, `not_after` | time, omitzero | X.509 keys. Also on a `relay-ticket` key made by rotation: `not_before` is when the key before it stops being accepted by relays (01 §8.2). |
| `created_at` | time | |

Keys are insert-only (any update is rejected); old intermediates are kept after rotation. Audit
rows show only `{purpose, tranche_id, not_after}`.

Inventory: one `root` (ECDSA P-256, 10 years), one `coordinator-identity` (an sx1 everyday
signature key, ECDSA P-521 + ML-DSA-87, made by `ca.NewSuiteKey`, `master/ca/ca.go:229-244`), one
`route-assertion`, one or more `relay-ticket` (Ed25519 each; more than one after
`relay rotate-ticket-key`, the newest by `created_at` signing); per non-relay tranche one `ssh-user-ca`
and one `ssh-host-ca` (Ed25519, never rotated) and one or more `intermediate` (ECDSA P-256,
90 days, capped at the root's expiry); the relay tranche has intermediates only. Certificate
profiles are in 01. The authority signs with the first intermediate (newest first) whose
validity covers now (`master/ca/ca.go:449-460`). The coordinator's mesh TLS key (§13.8) is **not** a `key`
row: it is generated in memory and never stored.

### 13.2.14 `policy`, `sshlog`, `hoststate`

- `policy` (one row, id `policy`): `{"id":"policy","policy":{"rules":[{from, to, ports, ssh_as?,
  require_touch?, ssh_forwarding?}]}}` with references in `kind:id` form (`*`, `self`,
  `user:<id>`, `group:<id>`, `node:<id>`, `tranche:<id>`). `ssh_forwarding` (bool, omitempty) is
  requires a non-empty `ssh_as` (`policy.Validate`). Default at init: one rule
  `from "*"`, `to "self"`, ports tcp/1-65535 and udp/1-65535 (`core/policy/policy.go:55-61`).
  Semantics in 04 and 09. Every `ssh_as` entry must be a login name
  (`validate.LoginName`, `core/validate/validate.go:65-82`): 1–32 bytes of ASCII letters,
  digits, `.`, `_`, `-`, not starting with `-`; `policy.Validate` refuses anything else
  (`rule <n> ssh_as: …`).
- `sshlog` (journal table, no foreign keys): `id`, `kind` (`user`|`host`), `node_id`,
  `target_id` (omitempty), `principals` (for user certificates the target-bound
  `login@<fqdn>` and nothing else; 09), `key_id`, `touch` (omitempty), `touch_window` (bool,
  omitempty: no touch was asked for this certificate because an earlier touch
  for the same source node, target and login covered it; the commit's actor is that touch's
  approver; 09), `issued`, `expires` (09). When the store can't commit the row the
  certificate is still issued, the whole record is written to the process log at error level
  (`SSH CERTIFICATE ISSUED WITHOUT A STORE RECORD: this line is its record`) and the coordinator
  reports itself unhealthy until restarted (`recordSSH`, `master/coord/ssh.go:394-425`; §13.6.1).
- `hoststate` (id `host`): `classical_auth_sunset` string, the sunset value seen at the last
  start (§13.11).

---

### 13.2.15 `retiredcerts`

The unexpired certificates of deleted nodes, kept so they stay on the revocation list
(`master/db/db.go:150-158`, table at `master/db/db.go:566-569`):

| Field | Type | Rules |
|---|---|---|
| `serial` | string | Row id; lowercase hex, as in `revoked_serials`. |
| `not_after` | time | The certificate's NotAfter; the row stops contributing once `now ≥ not_after`. |
| `node_id`, `node_name` | string | The deleted node (informative). |
| `retired_at` | time | When `node delete` ran. |

Rows are written only by `node delete` (`RetireNodeCerts`, `master/coord/netmap.go:591-617`),
which first deletes every row whose certificate has expired; nothing else prunes the table.
The rows written are the deleted node's live certificates (§13.2.8: superseded
node certificates included) plus its unexpired `revoked_certs`.
`Snapshot` (`master/coord/coord.go:464-466`) passes the rows to `revokedSerials`.

### 13.2.16 `dnsrecord`

Operator-defined DNS names (`core/model/model.go:876-950`, table and checks at
`master/db/db.go:616-698`): names under the mesh domain and **overrides** of any
other name. An override answers for its name and every name under it, ahead of any resolver.
Delivery to nodes is in 04 §5.1.

| Field | Type | Rules |
|---|---|---|
| `name` | string | Row id. Lowercase, no trailing dot, a valid domain (`validate.Domain`). Never `mesh_domain` itself. Under `mesh_domain`: not `master.<mesh_domain>` (the coordinator's mesh TLS name; `dns name "<n>" is the coordinator's mesh TLS name`, `master/db/db.go:666-668`), not a tranche zone `<t>.<mesh_domain>`, not an existing node's FQDN. Outside it: must not contain `mesh_domain` (be a parent of it), and must not be, or be a parent of, `control_host`, `webauthn_rp_id`, `gate_domain` or (when set) `relay_domain` (`dns name "<n>" would override …`). |
| `nodes` | []string, omitempty | Node ids (foreign keys: a node can't be deleted while a record points at it). Each must have a mesh address (relays can't be targets). Distinct, non-empty. |
| `addrs` | []string, omitempty | IP literals (A for IPv4, AAAA for IPv6); not multicast, zoned or IPv4-mapped; distinct; none inside any `mesh_cidr` prefix (name the node instead). `0.0.0.0` and `::` are allowed (they block the name). |
| `tranches` | []string, omitempty | Tranche ids (foreign keys) limiting which nodes receive the record; empty: all. |
| `comment` | string, omitempty | Why the record exists; ≤ 500 bytes, no control characters. |
| `created_by`, `updated_by` | string | Store actor (`host:<user>` for host commands). |
| `created_at`, `updated_at` | time | |

`nodes` and `addrs` together hold 1–16 targets. Node rows are checked the other way too: a
node can't be inserted, renamed or moved to another tranche if its new FQDN is a record's
name (`master/db/db.go:845-851`).

### 13.2.17 `dnssettings`

One row, id `dns` (`master/db/db.go:67-136`). Without the row the defaults apply: Google
`8.8.8.8:53`, `8.8.4.4:53`, then Cloudflare `1.1.1.1:53`, `1.0.0.1:53`.

| Field | Type | Rules |
|---|---|---|
| `id` | string | Always `dns`. |
| `upstreams` | []string (`ip:port`) | 1–8 resolvers, in order; not unspecified, loopback, multicast, zoned or IPv4-mapped; port non-zero; distinct. Empty only with `off`. |
| `off` | bool | Nodes keep their own resolvers (maps carry no `dns_upstreams`). |
| `comment` | string | ≤ 500 bytes. |
| `updated_by`, `updated_at` | string, time | |

The resolved list (`DNSUpstreams`, `master/db/db.go:97-106`) is the map's `dns_upstreams`
for every node.

### 13.2.18 `tombstone`

What is kept of a deleted node for relays (`master/db/db.go:160-174`, table at
`master/db/db.go:571-581`): its WireGuard key, which relays must go on refusing until the relay
tickets the node was last issued have expired (08).

| Field | Type | Rules |
|---|---|---|
| `node_id` | string | Row id. No foreign key (the node is gone). |
| `node_name` | string | Informative. |
| `wg_pubkey` | bytes | Exactly 32 bytes. |
| `tranche_id` | string, omitempty | The tranche the node was in: only relays serving it get the key in their denylist (08). Absent: every relay gets it. |
| `deleted_at` | time | When `node delete` ran. |
| `until` | time | After `deleted_at`; `deleted_at` + 24 h (`api.NetMapLeaseValid`). |

Written only by `node delete` (`RetireNode`, `master/coord/netmap.go:563-589`), which first
deletes every tombstone whose `until` has passed; deleted relay-tranche nodes get none (their
WireGuard key registers nowhere). A coordinator MUST keep a deleted node's key on the relays'
denylist for as long as a ticket issued to that node can still be valid.

### 13.2.19 `renewal`

A node's last certificate renewal, kept so that a renewal asked again with the same certificate
gets the same chain back instead of a refusal or a second certificate (03 §7;
`master/db/db.go:176-191`, table at `master/db/db.go:583-601`).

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

### 13.2.20 `restore`

One row, id `restore`, written by `master restore` (commit `restore`, §13.3.4;
`master/db/db.go:192-219`): `{"id":"restore","at":<time of the restore>,"seq":<the backup's
store sequence>}`. For 7 days after `at` a node presenting a certificate the restored store has
no record of may renew with it, if the certificate is newer than the one on record and names the
node's recorded owner, tranche and FQDN (03 §7). Unwatched.

## 13.3 Store semantics

Source: `master/store/*.go` (moved from `server/store`; the format is unchanged from v0.5.12).

### 13.3.1 Transactions and integrity (normative in effect)

Every change is one transaction with an **actor** and an **action name**. At commit the store
checks, against the merged state, for every written row: append-only tables (the journal
tables `sshlog` and `audit`) can't be changed or deleted; row validation (§13.2); unique keys;
foreign keys in both directions (a referenced row can't be deleted; every reference must
resolve). Any failure rejects the whole transaction; errors are joined into one message prefixed
`store: constraint violated:`. A transaction whose writes equal the stored bytes commits
nothing and writes no audit row. A commit whose log record would exceed the 256 MiB frame limit
is refused before anything is written (`store: record too large: commit "<action>" is <n>
bytes`).

**Watch sequence (normative in effect).** Besides the commit
sequence `seq`, the store tracks the sequence of the last commit that changed a **watched**
table: any table that is neither a journal table nor unwatched (§13.2.2). Long-polls wake only
on such commits and map versions are built from it (03 §5.5, `Store.Watch`,
`master/store/store.go:447-459,591-614`). A commit that writes only journal rows (plus its
audit row) — `ssh.host-cert`, `ssh.cert` without a touch — or only unwatched rows — a sign-in
(`session.create`), a key rename, a registration link, a relay usage report, `node.renew.used`,
`auth.prune` — changes no map version. A
replacement coordinator SHOULD likewise not wake every node for writes that change no map,
relay configuration or gate configuration.

**Store health (informative; `master/store/health.go`).** A snapshot that fails after a
commit does not fail the commit: the failure is logged, shown by `master status` (§13.6.1) and retried
after 1 min, doubling to at most 1 h; a state too large for one frame stops snapshots and
backups until restart while commits stay durable in the log. An I/O failure in the log or
journal makes the store refuse every later commit until restart. **New:** when journal rotation
had to delete a segment younger than 30 days (§13.3.3), the store reports itself not healthy
until restart, with the line `audit journal rotating fast: at <RFC3339> a segment whose newest
record was <age> old was deleted to stay within the size cap; find what is writing so much
(master audit), and copy the journal.* files off the host if you need that history`, and logs a
warning (`master/store/health.go:34-40,44-46,58-61,66-75`). `/healthz` (02) reports a store that
doesn't answer.

A replacement coordinator MUST enforce the same constraints; how it stores them is its own
affair.

### 13.3.2 Audit log (informative format; the existence of an audit trail is normative per spec §3)

Each commit appends one `audit` row in the same atomic record:

| JSON name | Type | Meaning |
|---|---|---|
| `seq` | uint64 | Commit sequence number. |
| `time` | time | Commit time (UTC). |
| `actor` | object | `user_id`, `credential_id`, `auth_class`, `host` (all omitempty). |
| `action` | string | e.g. `init`, `init.pki`, `tranche.add`, `tranche.relay`, `node.enroll`, `node.renew`, `node.service-cert`, `node.status.quarantined`, `node.transfer`, `node.demote`, `node.exit` (new), `user.reset_keys` (new), `ca.rotate`, `relay.usage`, `ssh.cert`, `ssh.host-cert`, `session.create`, `credential.add`, `credential.remove`, `host.env`, `config.set`. |
| `changes` | array | `{table, id, before?, after?}`; `before`/`after` are the row JSON (redacted for `reglink` and `key`), absent for insert/delete. |

Actor conventions: host shell `{"host":"host:<user>@<hostname>"}`; maintenance jobs
`{"host":"master:maintenance"}` (`master/coord/coord.go:384`, `master/auth/maintain.go:65`); node API
`{"user_id":<owner>,"host":"node:<node id>"}`; signed-in user `{"user_id","credential_id","auth_class"}`.
For an act approved with a touch bound to it (adding or removing a key, approving an enrollment; 02),
the actor is the approving assertion's user and credential, not the session's.

The audit log is a journal table (§13.3.3): it is not in memory or in
snapshots. `master audit` and the account page's sign-in list read it newest first; the
account page looks only at the newest 2000 journal entries (02 §8.2), and `master audit` may
read every journal file on disk. Rotated segments are kept for 30 days, up to 64 of them
(§13.3.3), so the on-disk audit trail is bounded (at most about 64 × 16 MiB plus the current
file); archiving older `journal.*` files is the operator's job (spec §3).

### 13.3.3 On-disk format (normative (data-compat))

Directory layout: 12 §12.5.3. The process takes an exclusive non-blocking `flock` on `lock`;
a second opener fails (`store: <dir> is in use by another process`).

Frame (`log` records, `snapshot` and journal files; `master/store/wal.go:15-45`):

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic `SSR1` (ASCII). |
| 4 | 4 | Payload length, uint32 little-endian (≤ 256 MiB, on reading and on writing). |
| 8 | 4 | CRC-32C (Castagnoli) of bytes 0–7, LE. |
| 12 | 4 | CRC-32C of the payload, LE. |
| 16 | n | Payload: JSON. |

Log record payload: `{"seq":N,"time":T,"ops":[{"t":<table>,"id":<id>,"v":<row JSON>},…]}`; a
delete op has no `v`. The audit row is the last op. Records are appended and fsynced per commit.
Journal-table rows (`audit`, `sshlog`) are in the log record like any other op.

Snapshot payload: `{"format":1,"seq":N,"time":T,"tables":{<table>:{<id>:<row JSON>}}}`, the
**non-journal** tables (a snapshot written before v0.3.x also held `audit` and `sshlog`). Tables
with no rows are left out (`master/store/store.go:654-676`); opening creates
every schema table anyway, so readers MUST treat a missing table as empty. Written
atomically (temporary `.tmp-snapshot-*`, fsync, rename, fsync dir), then the log is replaced by
an empty file. Taken every 1000 commits and when the store is closed (if anything changed).
Before the log is reset, the journal is fsynced.

**Journal files (`master/store/journal.go:20-45`).** Every commit appends one
frame to `<data>/journal` with payload
`{"seq":N,"ops":[{"t":<table>,"id":<id>,"v":<row JSON>},…]}`: the commit's journal ops (its
`sshlog` rows, if any, then its audit row). The journal is **not** fsynced per commit — the same rows are in the fsynced log
record — but before every snapshot, at rotation and on close. When `journal` reaches 16 MiB it is
renamed `journal.NNNNNN` (6 decimal digits, one more than the highest existing number, starting
at `000001`) and a new empty `journal` is started. **Retention (changed after v0.5.12;
`master/store/journal.go:335-383`, defaults `master/store/store.go:51-58,181-186`):** going from the
oldest rotated file to the 17th newest, a file beyond the newest **16** is deleted only if its
modification time (its newest record) is at least **30 days** old; younger ones are kept, but never
more than **64** rotated files (four times 16): beyond the 64th newest a file is deleted whatever its
age, and if it was younger than 30 days the store's health reports it (§13.3.1). (v0.5.12 deleted
every rotated file beyond the newest 16 whatever its age, so enough commits could push the audit
history out in days.) `journal.000000` holds rows migrated from a pre-v0.3.x store (§13.5). Readers go newest
first: `journal`, then `journal.NNNNNN` by descending number; the newest 2048 entries are cached
in memory.

Open/replay: load the snapshot (it must be one whole valid frame with `format` 1, else
`store: corrupt data`); journal-table rows found in it (a pre-v0.3.x snapshot) are queued for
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

`master backup [-dir DIR] [-keep N]` (`master/hostctl/commands.go:846-885`,
`master/store/store.go:732-775`): pin one moment — a consistent full snapshot (same payload and
frame as `snapshot`, but naming **every** state table, empty ones included, and without touching
the log) and the journal files at their present length: the whole current `journal` file plus
rotated files, newest first, as long as the total stays ≤ 64 MiB, written oldest first — seal
it, and write `<dir>/master-<UTC YYYYMMDDTHHMMSSZ>-seq<N>.ssbk` (mode 0600; dir default
`<data>/backups`, created 0700; the prefix was `hyperspace-` up to v0.5.x). Writers are held off only
while the moment is pinned, not while it is encoded, and the time in the name is the **snapshot's**
time (the same value the sealed header and the snapshot payload carry).

Output (`master/hostctl/commands.go:871-873`): exactly one line, the new file's path. The
installed backup unit passes the whole output to the upload hook as one argument (12 §12.6.3),
so a replacement MUST print nothing else on success.

Local pruning (`master/hostctl/commands.go:896-927`): after writing, all but the newest
`-keep` (default 30; 0 keeps all) regular files in `<dir>` named `master-*.ssbk`, by name
order, are removed (files named `hyperspace-*.ssbk` are not touched); what was removed goes to the
server's log.

File format (`master/ca/kek.go:126-216`). Written:

| Offset | Size | Content |
|---|---|---|
| 0 | 6 | ASCII `SSBK2\n` |
| 6 | 4 | Header length `h`, uint32 **big-endian**, ≤ 4096 |
| 10 | `h` | Header: JSON `{"format":2,"seq":<snapshot seq>,"time":<snapshot time, UTC>}` (Go `encoding/json` of `BackupHeader`), readable without the KEK |
| 10+`h` | 12 | AES-GCM nonce |
| 22+`h` | rest | AES-256-GCM ciphertext + 16-byte tag of the plaintext: the framed snapshot followed by zero or more journal frames; key = KEK, AAD = ASCII `subspace-backup:2\n` followed by the header bytes exactly as written |

Still read (written up to v0.5.7, so never by a v0.6.0-next master):

| Offset | Size | Content |
|---|---|---|
| 0 | 6 | ASCII `SSBK1\n` |
| 6 | 12 | AES-GCM nonce |
| 18 | rest | AES-256-GCM ciphertext + tag of the same plaintext; key = KEK, AAD = `subspace-key:backup` |

A reader MUST refuse any other magic, an `SSBK2` header that is longer than 4096 bytes, runs
past the file, is not JSON or whose `format` is not 2, and — after decryption — an `SSBK2`
header whose `seq` or `time` differs from the `seq` and `time` of the snapshot payload inside
(`master/cmd/master/restore.go:118-121`). The header is bound to the content by the AAD: a
file whose header was changed, or moved onto another backup, does not open. The KEK is never in
the backup.

Restore (`master restore <backup-file> [-data DIR] [-newer-than REF [-allow-older]]`,
`master/cmd/master/main.go:528-583`, `master/cmd/master/restore.go`,
`master/store/store.go:799-836`):

1. Decrypt; read the snapshot's `seq` and `time`; print `Backup: store seq <N>, snapshot taken
   <RFC 3339> (format <1|2>).`
2. **Age check.** The file name vouches for nothing (whoever can write to the backup
   store can put an older backup under a newer name; restoring it would bring back revoked
   nodes, suspended users and removed keys), so the comparison uses the sealed `seq` and `time`.
   `-newer-than REF` takes `seq:N`; an RFC 3339 time or `YYYY-MM-DD` (UTC); or a backup file
   name or path whose file name matches `^master-(\d{8}T\d{6}Z)-seq(\d+)\.ssbk$`
   (`master/cmd/master/restore.go:32`; a `hyperspace-…` name is not recognized). The backup is *older* when: for
   `seq:N`, its seq < N; for a time or a name, its snapshot time is more than 1 min before the
   reference time; for a name also when its seq is lower than the name's and its time is less
   than 1 s after the name's. An older backup is refused unless `-allow-older` is given (then a
   WARNING is printed). `-allow-older` without `-newer-than` is an error. Without a reference
   nothing is refused and a reminder to check is printed.
3. Require an empty or absent target directory; check the snapshot frame, that the rest is a
   sequence of whole valid frames, `format` 1 and that every table is known; write the snapshot
   as `snapshot` and the journal frames (if any) as `journal`.
4. Open the store and unseal the keys to prove the KEK matches (any failure:
   `restored data does not open: …`; the restored files stay in the directory).
5. Commit `restore` (actor `host:<user>@<host>`): the `restore` row (§13.2.20).

Because the root, intermediates and coordinator identity are restored unchanged, nodes and
relays reconnect without re-enrolling; a node that renewed its certificate after the backup was
taken renews again on first contact during the next 7 days (§13.2.20, 03 §7). Audit history
older than what the backup held is only in the archived `journal.*` files.

**Interop note (data-compat):** a v0.5.x backup decrypts and is written out (steps 1–3) if the KEK
is the one it was sealed with, but step 4 fails: the old `coordinator-identity` key is an Ed25519
seed, not a suite-tagged key (§13.5), so a v0.6.0-next master can't restore a v0.5.x network. A
v0.5.x coordinator fails the same way on a v0.6.0-next backup (`ca: bad sealed Ed25519 seed`). A file
whose magic is neither `SSBK2` nor `SSBK1` is refused with `ca: not a master backup`.

---

## 13.4 `master init` (normative in outcome)

Source: `master/cmd/master/main.go:106-206`, `master/db/init.go`,
`master/coord/coord.go:246-273`, `master/coord/relay.go:54-98`.

Flags (`master/cmd/master/main.go:107-117`): `-data` (default `/var/lib/master`), `-env` (default
`/etc/master/.env`), `-control-host`, `-rp-id`, `-mesh-domain`, `-mesh-cidr`, `-gate-domain`,
`-admin`, `-link-ttl` (default 24 h), `-chown`. `-control-host`, `-mesh-domain` and `-gate-domain`
have built-in defaults that name the upstream operator's own domains (not reproduced here); a
deployment passes its own. Requires `-admin` and `-mesh-cidr`. Steps, in order:

1. Build the deployment (`-rp-id` defaults to `-control-host`) and run `Deployment.Check`.
2. Load `.env` (§13.11). If the KEK file does not exist, create its directory (0700) and a new
   KEK file (§13.7). Load the KEK.
3. Open (create) the store.
4. Commit `init` (actor `host:<user>@<host>`): fail with `db: already initialized` if a config
   row exists; insert the config row; insert the first user (`status:"active"`,
   `roles:["superadmin"]`, no enroll tranches; `master/db/init.go:33-36`).
5. Commit `init.pki` (`InitPKI`, `master/coord/coord.go:246-273`): create and insert the root CA
   (name-constrained to `mesh_domain`, with `control_host` and `gate_domain` excluded, and IP SANs
   permitted only inside the `mesh_cidr` prefixes; 01), the coordinator identity key (an sx1
   signature key, `ca.NewSuiteKey`, §13.2.13) and the Ed25519 route-assertion key; insert the
   default policy. Fails if a root already exists. A root is never replaced.
6. `EnsureRelay`: create the relay-ticket key (commit `ca.relay-ticket-key`) and the relay
   tranche with its intermediate constrained to `relay.<mesh_domain>` (commit
   `tranche.relay`).
7. Record the host settings (commit `host.env`).
8. Issue the superadmin's registration link (commit `user.register-link`, lifetime `-link-ttl`,
   default 24 h, max 7 days) and print it.
9. Close the store (final snapshot). With `-chown USER` (as root): chown every path under the
   store directory and the KEK file to that user.

Init creates **no user tranches**: they are made afterwards with `tranche add` (the
output suggests `core` level 0, `cloud` level 1 routable, `edge` level 2 exposed routable,
`gate` level 3 gate). It creates no `svc-relay` user (made on the first relay approval) and no
SSH CAs for the relay tranche. The first superadmin may enroll nodes only after `user tranches
<admin> +<tranche>`.

**Informative: how the live next network was initialized** (`deploy/next/install-master.sh:57-68`).
On a host whose store is empty the install script runs, before the server first starts (host
commands open the store themselves while no server runs):

```sh
master init -chown master -data /var/lib/master -env /etc/master/.env \
    -control-host CONTROL_HOST -mesh-domain MESH_DOMAIN -gate-domain GATE_DOMAIN \
    -mesh-cidr MESH_CIDR -admin ADMIN
master tranche add core  -level 0
master tranche add cloud -level 1 -routable
master tranche add edge  -level 2 -exposed -routable
master tranche add gate  -level 3 -gate
master user tranches ADMIN +core +cloud +edge
```

so the superadmin may enroll into every tranche but `gate`. The server then runs as `master serve
-data /var/lib/master -env /etc/master/.env -withhold-from-old-clients` (a systemd drop-in,
`deploy/next/install-master.sh:47-55`); `relay_domain` is set afterwards with `master config set
relay_domain`. To enroll the gate, `scripts/deploy-next.sh install-midway` gives the admin `+gate`,
creates a service account (`master user add svc-midway -role service`, name configurable) with
`+gate`, and after the admin approves midway's enrollment hands the node to it with `master node
transfer` (`scripts/deploy-next.sh:154-171`).

## 13.5 Startup and migrations

**There is no migration from a v0.5.x store.** `master` opens a store directory with the same
code as v0.5.12 (the table set and format are the same), and then unseals every key
(`LoadAuthority`, `master/coord/coord.go:275-282`). A v0.5.x store's `coordinator-identity` key is a
sealed 32-byte Ed25519 seed; `master` reads it as a suite-tagged private key (`unsealSuite`,
`master/ca/ca.go:246-261`): the seed's first two bytes are taken for a suite id, so opening fails with
`suite: malformed value` (id 0), `suite: unknown suite: <n>` or, for id 1, `suite: malformed value`
from the key parser (and with another KEK, earlier, when unsealing). `serve` and every host command
then exit with that error; `restore` reports `restored data does not open: …`. The default paths
differ too (`/var/lib/master` and `/etc/master/.env`, where v0.5.x used `/var/lib/hyperspace` and
`/etc/hyperspace/.env`), so a master installed beside an old coordinator doesn't find its store. Rows
a v0.5.x store holds would also fail validation on their next write (`roles ["member"]`, 1184-byte
`mlkem_static_pubkey`). A new network starts with `master init` (§13.4). The migrations below are the
ones the code still carries for older stores of the same generation.

On every `master serve` (`master/cmd/master/main.go:251-464`), before serving:

0. **Host file check (normative for a drop-in coordinator host;
   `master/cmd/master/hostcheck.go:20-111`, `master/hostenv/hostenv.go:117-160`).** `serve`
   refuses to start (`refusing to start: …`) unless: the `.env` file, if it exists, is a regular
   file, not writable by group or others, and owned by root or by the process's effective uid;
   and the KEK file is a regular file with mode exactly 0400 owned by the process's effective
   uid. Also: every directory above `.env` and above the KEK file (after resolving links)
   must be owned by root or the effective uid and not writable by group or others unless it is
   sticky (as `/tmp`); and the backup upload hook `backup-upload` beside `.env`, if present,
   must be a regular file (not a link) owned by root or the effective uid and not writable by
   group or others. Host commands run without a server make the same check
   (§13.6); `init` and `restore` don't.
1. Load `.env`; log a warning if the sunset was defaulted and for each unknown variable.
2. Load the KEK; open the store (log `seq`, snapshot seq, replay count, `migrated_to_journal`
   count, torn tail), including the journal migration below; refuse with
   `store is not initialized; run master init` if there is no config row; unseal the keys (a
   v0.5.x store fails here, above). **Clock check (informative):** a warning is logged (`the host clock looks wrong: …`) when the clock
   reads more than 2 min before the newest commit or snapshot in the store, or (Linux,
   `adjtimex`) the kernel reports it unsynchronized (`master/hostenv/hostenv.go:98-115`,
   `master/hostenv/clock_linux.go`). Startup continues. The installed unit is ordered after
   `time-sync.target` (12 §12.6.3).
3. Unseal the authority: every key except the root is unsealed and kept in memory; the root
   stays sealed and is unsealed only while signing an intermediate or the mesh TLS certificate.
4. `EnsureRouteKey`: if no `route-assertion` key exists (stores from before gate support),
   create one (commit `ca.route-key`).
5. `EnsureRelay` (stores from before relays): create the relay-ticket key if missing and the
   relay tranche + intermediate if missing. Idempotent.
6. Record the host settings; if the sunset changed since the last start, log a warning (with
   whether it was postponed).
7. Read `-attestation-roots` / `-allowed-aaguids` (§13.8; an unreadable file, a file with no
   certificate, a bad AAGUID, or `-allowed-aaguids` without roots stops startup) and log `new
   security keys need trusted attestation` when roots are set. Log the classical-auth sunset
   status; log CRITICAL when any admin (superadmins included: `AtLeast(admin)`) lacks a PQ
   credential and 30 days or fewer remain before the cutoff (`master/auth/sunset.go:113`). In
   v0.6.0-next every credential is classical, so this fires from 30 days before the cutoff onward
   (also after it has passed) whenever an active admin or superadmin exists (informative).
8. Start the maintenance jobs (§13.9; the first run rotates due intermediates, issues the
   mesh TLS certificate and prunes sessions and links). Open the listeners and restore the
   pending pool's node addresses from `<data>/node-addrs.json` (§13.8). Outside `-dev` mode, issue
   the mesh TLS certificate (§13.8) — failure aborts startup with `mesh TLS certificate: …` — and
   then serve.

A key for the made-up credentials shown for unknown usernames at sign-in (02) is
derived at every start as HMAC-SHA-256(key = HMAC-SHA-256(key = KEK, `subspace-kek-derive-v1`),
message = `sign-in decoys`) (`master/ca/kek.go:67-92`, `master/cmd/master/main.go:241-244`);
nothing is stored. (Informative: only its stability across restarts and restores is
observable.)

**`-withhold-from-old-clients`** (default false): see 04 for what it changes in maps.
Without it `serve` logs at start that clients older than v0.5.8 are still told the names and
addresses of the peers they may only answer. The live next network runs with it on
(`deploy/next/install-master.sh:53`). `master status` reports it (§13.6.1).

Tolerances the data model still has: tranche rows carrying the obsolete `may_relay_for` field
load fine and lose it on the next write; credentials without `position` sort by `created_at`;
tranches without `last_ip4` start the round-robin cursor at their highest used address
(§13.10); nodes without `node_cert_not_after` fall back as described in §13.2.8.

**Journal migration (`master/store/store.go:248-301,411-432`; informative, only a pre-v0.3.x store
needs it).** When a store's snapshot still holds `audit` or `sshlog` rows, the first open:

1. writes them, in id order, as journal frames into `journal.000000` (atomically, only if that
   file does not exist yet): audit rows keep their commit `seq`, SSH-log rows get `seq` 0; one
   row per frame;
2. appends journal rows from log records newer than the journal (as on every open);
3. takes a snapshot without the journal tables, so the rows now live only in the journal.

The count is logged as `migrated_to_journal`. A crash between steps 1 and 3 repeats steps 2–3 on
the next open without rewriting `journal.000000`.

**Downgrade:** there is none to v0.5.x (above). Store and backup formats are those of v0.5.12, so
the v0.5.x notes on table sets and older stores no longer apply to any store a v0.6.0-next master
can open.

---

## 13.6 Admin command surface (host commands)

All administration in v0.6.0-next is through host commands (`master <command>`) run on the
coordinator host (12 §12.3.6); the web UI has no admin pages (02). Host-shell access is the trust root
(spec §3d), so host commands need no key touch and no role: whoever runs them may, for example, add a
superadmin. Records that need a user as creator (pinholes, routes) are attributed to the **first user in
id order whose role is admin or superadmin** (`hostUserID`, `master/hostctl/commands.go:985-994`); the
audit row names the host actor. Unless stated, each mutating command is one commit with action
name in parentheses.

**Audit actor (`master/hostctl/hostctl.go:136-187`, `master/hostctl/peercred_linux.go`).**
For a command that arrives over the control socket (12 §12.3.6), the actor is
`host:<user>@<hostname>` where `<user>` is the name of the **socket peer's uid** as the kernel
reports it (`SO_PEERCRED` on Linux; `uid<N>` when the uid has no name, `unknown` when the
credentials can't be read) and `<hostname>` is the server's. The `caller` field of the request
is overwritten and never trusted. A replacement coordinator MUST take the audit actor from the connection, not from the
request. Commands run directly against the store (no server running) use the invoking process's
own user.

**Without a server (`master/cmd/master/main.go:503-517`,
`master/cmd/master/privs.go:12-73`).** A host command run as root when no server is running
first switches the whole process (no supplementary groups) to the owner of the store directory
when that is not root, and refuses if it can't (`the server is not running; running as root in
<dir>, which uid <n> owns, is refused, …`); it then makes the host file check of §13.5 step 0
before opening the store, and runs the command marked *offline* (`hostctl.ExecuteOffline`,
`master/hostctl/hostctl.go:92-97`), which only `status` looks at (§13.6.1). The live next network's
install script uses this to make tranches before the server first starts (§13.4).

### 13.6.1 `status`

Prints (`master/hostctl/commands.go:1007-1086`): one `UNHEALTHY: <problem> (<n>
times since <RFC3339>)` line per problem the running coordinator has raised (e.g. SSH
certificates issued without a store record, §13.2.14; a problem stays until restart);
`store seq N`; `  STORE <condition>` when the store is not healthy (§13.3.1, including the new
journal-rotation warning);
the classical-auth sunset (`last day <date> UTC (cutoff <RFC3339>)`, `
[default]` if defaulted, then `PASSED: …` or `<n> days left`); users without a PQ credential and
whether every admin has one; a CRITICAL line when admins would be locked out; the soonest
intermediate expiry; **(new)** the state of `-withhold-from-old-clients`
(`master/hostctl/commands.go:1039-1057`): with no server running, `-withhold-from-old-clients:
unknown, no server is running (it is a flag of master serve); ` followed by `<n> nodes report a
client older than v0.5.8: <names>` or `no node reports a client older than v0.5.8`; with a server
running without the flag, `-withhold-from-old-clients is off; <n> nodes report a client older than
v0.5.8: <names>` or `-withhold-from-old-clients is off, and no node reports a client older than
v0.5.8: turn it on (docs/operations.md, Compatibility switches)`; nothing when it is on. Then each
active route whose review is due within 30 days;
`route <host> is NOT SERVED: <error> (correct it with: master route edit <host> ...)` for
each active route whose rules don't parse (§13.2.10), and for each node with status `active`
(relays included) whose keys expire within 30 days `node <name> (<tranche>): keys expire
<date>, <note>: master node reauthorize <name>` — `<note>` is `<n> days left` (≤ 30 days),
`<n> days left!` (≤ 7 days), `<n> hours left!!` (≤ 24 h) — or `node <name> (<tranche>): keys
EXPIRED on <date>; it is out of the mesh until: master node reauthorize <name>`; and
`<u> users, <t> tranches, <n> nodes`.

### 13.6.2 Users

- `user add <username> [-role superadmin|admin|user|service] [-display NAME] [-ttl 1h]`
  (`user.add`, `master/hostctl/commands.go:69-95`): insert the user with `roles` `[<role>]` (default
  `user`; `-admin` is gone; any other value fails row validation, §13.2.3). For a person, then
  issue a registration link (separate commit) and print `Registration link for <u> (valid until
  <RFC3339>, works once):` + the link. For `service`, print `service account <u> added: it never
  signs in; enroll its nodes with a token` and no link (there is no token enrollment at `fded081`:
  a service account's nodes are enrolled by a person and handed over with `node transfer`, §13.4).
  No quorum or approval applies (§13.2.3).
- `user register-link <username> [-ttl 1h]` (`user.register-link`): new link; the user must be
  active and not a `service` account. The user's older unused links are voided in the same commit
  (§13.2.12).
- `recover <admin-username> [-ttl 1h]`: same as `register-link` but refuses a user whose role is
  not admin or superadmin (break-glass).
- **(new)** `user reset-keys <username> [-ttl 1h]` (`user.reset_keys`,
  `master/hostctl/commands.go:180-213`): in one commit, set every credential of the user that is not
  `removed` to `removed`, delete the user's sessions and void the user's unused links
  (`auth.EndUserAccess`); then issue a new registration link as `register-link` does (its own
  commit) and print `<u>: <n> key(s) removed, sessions and links ended` and the link. Refused for a
  `service` account (`<u> is a service account: it has no keys`). It doesn't change the role or
  status, and nodes the user enrolled keep their certificates.
- `user list`: table `USER ROLES STATUS KEYS MAY ENROLL INTO`; KEYS is `<active> (pq <n>)`.
- `user tranches <username> [+t|-t …]` (`user.tranches`): add/remove tranche names in
  `enroll_tranches`; prints `<u> may enroll into: <names>`.
- `user suspend|resume <username>` (`user.suspended` / `user.active`). `suspend`
  also deletes the user's sessions and voids the user's unused registration links (§13.2.3). It
  doesn't check roles: the last superadmin can be suspended.

### 13.6.3 Tranches

- `tranche add <name> -level N [-exposed] [-routable] [-gate] [-desc TEXT] [-subnet CIDR]`
  (`tranche.add`): `-level` required (≥ 0). A name a node holds is refused (§13.2.7). Generates the intermediate (constrained to
  `<name>.<mesh_domain>`, signed by the root), SSH user CA and SSH host CA, then in one commit
  inserts the tranche (`exposed` = `-exposed` or `-gate`; subnet = `-subnet` or the first free
  /16, §13.10) and the three keys. Prints `tranche <name>: level N, subnet <cidr>, zone
  <name>.<mesh_domain> (intermediate CA and SSH CAs created)`.
- `tranche list`: table `TRANCHE LEVEL SUBNET FLAGS NODES CA EXPIRES`, sorted by level; SUBNET
  `-` for the relay tranche; FLAGS from `exposed,gate,relay,routable`.

### 13.6.4 Nodes

- `node list`: table `NODE TRANCHE ADDRESS OWNER STATUS OS CLIENT NAT LAST SEEN KEYS EXPIRE
  ENROLLED WITH LAST KEY`. CLIENT is the client version the node last reported in a
  sync, `-` for relays and for nodes not heard from since the server started. LAST SEEN is from
  memory (relays: last usage report). KEYS EXPIRE carries the note of §13.6.1 in parentheses
  when 30 days or fewer remain (`(EXPIRED)` afterwards).
- `node quarantine|release|disable|enable <node>` (`node.status.<status>`).
- `node delete <node>` (`node.delete`, `master/hostctl/commands.go:284-309`): also deletes the
  node's `relay`, `relayusage` and `renewal` rows, records its unexpired certificates
  in `retiredcerts` (§13.2.15) and its WireGuard key in `tombstone` (§13.2.18). Other nodes'
  `exit_users` are not touched (they name users, not nodes).
- `node rename <node> <new-name>` (`node.rename`, `master/hostctl/commands.go:310-329`). If the
  name actually changes, every live certificate of the node is retired into
  `revoked_certs` in the same commit (they name the old FQDN, which another node may take at
  once). Prints `<old> is now <new>; it renews its certificate automatically`. The new
  name must not be reserved for nodes or a tranche's name (§13.2.8).
- `node reauthorize <node> [-days N]` (`node.reauthorize`,
  `master/hostctl/commands.go:1088-1128`): set `key_expires_at` to now + N days. N defaults to,
  and may not exceed, the tranche's key lifetime (90 days exposed, else 180); `-days` outside
  1..that is refused. Prints `<node>: keys now expire <date> (was <date>)`, a note when the node
  is not `active`, and a note about its certificate: expired but within 30 days (it renews by
  itself on next contact) or expired more than 30 days ago (it can't renew any more; delete and
  enroll again).
- `node restrict <node> [<target>,...|none]` (`node.restrict`,
  `master/hostctl/commands.go:335-369`, `master/coord/policynames.go:171-202`): with one
  argument, shows the node's restriction; with targets (`self`, `user:NAME`, `group:NAME`,
  `node:NAME`, `tranche:NAME`, comma-separated; names resolved to ids), sets `restrict_scope`
  (§13.2.8); `none` clears it. `*` is refused. A restricted node can't use an exit node.
- **(new)** `node exit <node> [<user>,...|off]` (`node.exit`, `master/hostctl/commands.go:370-422`):
  with one argument, prints `<node> is an exit node for the nodes of: <u1>, <u2> (they turn it on
  with subspace exit <node>)` or `<node> is not an exit node` (a stored id with no user is left
  out). With `off`, clears `exit_users`. Otherwise `exit_users` is **replaced** by the users named
  (comma-separated usernames, resolved to ids, duplicates dropped, in the order given), and the
  same line is printed; refused when the node's recorded `os` is set and is not `linux` (`<node>
  runs <os>: only a Linux node can be an exit node`), for an unknown user, and for a `service`
  account (`<u> is a service account: its nodes don't browse the internet`). The node's tranche,
  status and owner are not checked here (an inactive exit serves nobody, §13.2.8). What it changes
  in maps is in 04; the client side (`subspace exit`) in 05 §12 and 12.
- `node transfer <node> <username>` (`node.transfer`, `master/hostctl/commands.go:423-444`): the
  new owner must be allowed in the node's tranche and own fewer than 100 nodes. The new owner may
  be a `service` account (this is how midway's node gets its service owner, §13.4). If the
  owner actually changes, the node's live certificates (§13.2.8) are retired into
  `revoked_certs` (fallback NotAfter now + 7 days) in the same commit.
- `node demote <node> <tranche>` (`node.demote`, `master/hostctl/commands.go:445-471`): set the
  tranche, allocate a new IPv4 address in it (§13.10, round robin, updating the tranche's
  `last_ip4`), clear `mesh_ip6`, and retire the node's certificates as for a transfer.
  Prints `<node> moved to <tranche> with address <ip>; it renews its certificate
  automatically`. The store refuses non-demotions, moves out of a gate tranche and moves that
  would strand a route (§13.2.8).

Renames, transfers and demotions change the node's identity (name, owner, tranche) without
reissuing its certificate; all three retire every certificate the node holds, so they are
listed in `revoked_serials` at once and relays (07/08) and midway (11) refuse them. The node
learns of the change from a 409: a certificate that is in `revoked_certs`, or that
has expired, is good for `/node/renew` only and gets 409 on every other call
(`master/coord/renew.go:162-186,225-266`; 03 §7), and the client answers a 409 by renewing.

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
  policy.
- `policy test <from-node> <to-node> <proto/port>`: prints `ALLOW|DENY <from> -> <to> <port>
  (step: <step>)` and the reason (04).

### 13.6.7 Routes

- `route add <label> -to NODE:PORT [-https] -access public|user|mesh [-users a,b] [-groups g]
  -paths /p,/q [-methods GET,POST] [-body-limit 1048576] [-rate 10/s] [-jail 20/10m]
  [-cross-origin] [-compress] [-review 180d] [-gate-node NODE]` (`route.add`): scheme `http`
  unless `-https`; review = now + `-review` (`<N>d` or a duration, ≤ 180 days); gate =
  `-gate-node`, or the only gate tranche (error if there are zero or several). **(new)** A target
  port of 22 is refused (`a route can't target port 22: routes carry HTTP, not SSH`,
  `master/hostctl/commands.go:712-717`). `-methods` is upper-cased; `-cross-origin` and `-compress` set the new fields; `-rate`,
  `-jail` and `-methods` values that don't parse are refused (§13.2.10). `geo` and
  `deny_anonymizers` cannot be set from the CLI.
- `route list`: `ROUTE TARGET ACCESS PATHS RULES STATUS REVIEW BY`. RULES joins the
  methods with `+`, `rate <r>`, `jail <j>`, `cross-origin`, `compress`, or `-`; STATUS shows
  `not served (rules; see status)` for an active route whose rules don't parse.
- `route edit <label> [-paths /p,/q] [-methods GET,POST] [-body-limit N] [-rate 10/s]
  [-jail 20/10m] [-cross-origin=true|false] [-compress=true|false]` (`route.edit`,
  `master/hostctl/commands.go:1224-1276`): changes only the rules given (an empty
  string clears methods, rate, jail or paths); at least one flag; the rules are checked whatever
  the route's status.
- `route disable|enable|delete <label>` (`route.<op>`).
- `route renew <label>` (`route.renew`): `renewed_at = now`, `review_at = now + 180 days`,
  `status = active`.

### 13.6.8 CA, audit, backup

- `ca status`: root CN, expiry, permitted/excluded names; then `root CA IP constraints:
  permitted [...], excluded [...]`, or `root CA IP constraints: none (made before they existed;
  intermediates refuse IP SANs)` for older roots; table `TRANCHE INTERMEDIATE EXPIRES LEFT STATE`
  (`rotation due` when under 30 days).
- `ca rotate` (`ca.rotate` per tranche): rotate every tranche that is due (same as the hourly
  job, §13.9); prints `rotated: [names]`.
- `audit [-n 30] [-user NAME]`: newest first, at most `n` rows matching; columns `TIME (UTC)
  ACTOR KEY ACTION CHANGED` (CHANGED = table names). ACTOR is `<username>/<auth_class>[ via
  <host>]` or the host string; `-user NAME` keeps only rows whose actor is the user NAME
  (ACTOR starts with `NAME/`). Reads the audit journal newest first (§13.3.3); rotated
  segments are read only as far as `-n` needs (`master/hostctl/commands.go:607-655`). Deleted segments are
  gone.
- `backup [-dir DIR] [-keep N]`: §13.3.4.

### 13.6.9 Releases

`release list`, `release publish <dir>`, `release offer <version>`: unchanged from v0.5.12; see 10
§5. Releases live in `<data>/releases` on disk, not in the store (no audit rows). A new network has
none, and nothing in the next deployment publishes one (10 §4.3).

### 13.6.10 Relays and config

- `relay list`: relays sorted by priority then name: `RELAY PRIORITY STATUS SERVES ENDPOINTS DAY
  EGRESS/CAP USED REGISTRATIONS LAST SEEN` (decimal units, `unlimited` when the cap is 0).
- `relay show <name>`: the key expiry carries the note of §13.6.1 and the
  `node reauthorize` hint when 30 days or fewer remain.
- `relay set <name> [--priority N] [--serves t1,t2|all] [--endpoint udp:HOST:PORT]…`
  (`relay.set`): at least one flag. Endpoints replace the list (deduplicated; host lowercased,
  trailing dot removed; IPv6 in brackets). Priority 0–2^32−1. `--serves all` or empty clears the
  list. Activation rule in §13.2.11.
- `relay disable|enable <name>` (`relay.disabled` / `relay.active`).
- `relay rotate-ticket-key [--overlap 24h]` (`ca.relay-ticket-key.rotate`,
  `master/hostctl/relay.go:39-43,272-291`): stores a new relay ticket key that signs from now
  on; relays keep accepting the previous one for `--overlap` (0 to 24 h, default 24 h; 0
  refuses it from each relay's next sync), and every node gets a new map at once. Prints
  `relay ticket key rotated; relays accept the old key for <d> more` or `… relays refuse the old
  key from their next sync` (01 §8.2, 08).
- `config show`: the six deployment variables (`relay_domain` shows `(not set)`).
- `config set relay_domain <domain>` (`config.set`): lowercased, trailing dot removed;
  `Deployment.Check` must pass, and every configured relay endpoint host must remain valid under
  the new domain. Any other variable: `"<name>" can't be changed after init; only relay_domain
  can`.

### 13.6.11 DNS (`master/hostctl/dns.go`)

Name parsing (`dnsName`, `master/hostctl/dns.go:53-78`): the input is
lowercased. A name written with a trailing dot, or already under `mesh_domain`, is taken as
given (minus the dot). Otherwise a single label (`grafana`) or a name whose last label is an
existing tranche's name (`nas.core`) is relative: `.<mesh_domain>` is appended. Anything else
(`ads.example.net`) is an outside name, taken as given (§13.2.16). A target is an IP literal or a node name; `0.0.0.0` and `::` block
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

Source: `master/ca/kek.go`, `master/ca/ca.go:93-122,229-261`.

- KEK file: 32 random bytes as 64 lowercase hex characters followed by `\n`; created with
  `O_EXCL` and mode 0400 (never overwritten). On load, surrounding whitespace is trimmed and the
  hex must decode to exactly 32 bytes.
- Cipher: AES-256-GCM, 12-byte random nonce. `Seal(name, pt)` = `nonce || ciphertext || tag`
  with associated data `"subspace-key:" + name`. For a key row, `name` is the key's `id`, so a
  sealed blob cannot be moved to another row. For `SSBK1` backups (read only), `name` is
  `backup`; `SSBK2` backups use the same cipher with the associated data of §13.3.4.
- Sealed plaintext: ECDSA keys (root, intermediates) as PKCS#8 DER; Ed25519 keys (SSH CAs,
  route-assertion, relay-ticket) as the 32-byte seed; **(changed)** the `coordinator-identity`
  key as the **suite-tagged** sx1 signature private key: u16be suite id `0x0001` ‖ P-521 private
  scalar (66 bytes, big-endian) ‖ ML-DSA-87 seed (32 bytes) = 100 bytes (`NewSuiteKey`,
  `unsealSuite`, `master/ca/ca.go:229-261`; 06 §2.5). It was an Ed25519 seed up to v0.5.x, which
  is why a v0.5.x store doesn't open (§13.5).
- The KEK is never written to the store or to backups. Escrow (e.g. a secrets manager) is the
  operator's job, outside the binary.
- The root key is unsealed only while signing an intermediate or the coordinator's mesh TLS
  certificate (§13.8); other keys are unsealed at startup and held in memory.
- The mesh TLS private key is never sealed or stored; it exists only in memory.
- `master serve` refuses to start on a KEK file that is not mode 0400 and owned
  by the user it runs as (§13.5 step 0).

A coordinator that opens an existing store or backup MUST use exactly this format; a fresh
coordinator MAY protect keys differently.

---

## 13.8 TLS and ACME serving (normative for the externally visible parts)

Source: `master/cmd/master/main.go:356-464`, `master/cmd/master/listen.go`,
`master/cmd/master/nodeaddrs.go`, `master/coord/meshtls.go`, `core/ratelimit/*.go`, `core/acme/*.go`.
TLS requirements toward nodes (client-certificate verification, 409 identity rules, SNI) are in
01 and 03.

- One HTTPS listener (default `:443`) serves the web UI and the node API. **TLS 1.3 only**
  (`MinVersion` TLS 1.3, `master/cmd/master/listen.go:51-56`): a client, relay or midway that
  can't negotiate TLS 1.3 can't reach the coordinator. ALPN `h2`, `http/1.1` (plus `acme-tls/1` when ACME is used). Client
  certificates are requested and verified per 01 (`c.TLSClientAuth`). HTTP server limits
  (`master/cmd/master/listen.go:19-41`): header read 10 s, idle 2 min, headers ≤ 64 KiB and at
  most 32 concurrent streams per HTTP/2 connection. There is no
  whole-request read or write timeout (a sync is a long-poll); request bodies have their own
  deadline where they are read (02, 03).
- **Connection pools (informative for numbers; `core/ratelimit/conn.go:15-82,188-221,269-338,355-573`,
  `core/ratelimit/history.go:11-123`, `core/ratelimit/stall.go:15-153`,
  `master/cmd/master/listen.go:58-134`, `master/cmd/master/nodeaddrs.go:19-91`, flags
  `master/cmd/master/main.go:264-267`).** Each listener (the port-80 one too) wraps its TCP listener
  (not the TLS one) in `ratelimit.Listener`; the HTTP server's `ConnState` and `ConnContext` hooks
  tell it what each connection is and does, and its handler is wrapped by `CutStalls`. Every
  connection starts *pending* and is classified at its first request:
  - **Accept rate:** new connections per client address are rate-limited (tiered: per address a
    burst of `max(64, -max-conns-per-client)` and one more every 125 ms, i.e. 8/s; four times that
    per IPv4 /24 or IPv6 /48). One over its rate is closed on arrival and displaces nobody.
  - **Node pool:** a connection whose TLS handshake showed a client certificate that verifies (01
    §5.1) **and**, at its first request, is the current, unexpired certificate of a node still on
    record (`ConnNode`, `master/coord/renew.go:100`; deleted nodes, retired and renew-only
    certificates are served as anonymous); at most `-max-conns` (1024), `-max-conns-per-client`
    (64) and **8 per node**. Never displaced or expired by the pool (the server's 2-minute idle
    timeout applies); one that doesn't fit is served as anonymous (`node_pool_full`).
  - **Anonymous pool:** every other connection after its first request. At most
    `-max-anon-conns` (1024) and `-max-anon-conns-per-client` (8). Closed after 15 s idle, at the
    first idle moment past 60 s, at 5 min regardless, and as soon as one write of a response has
    made no progress for 15 s (`CutStalls`: writes are handed on in 32 KiB pieces and each must
    finish in time; on HTTP/2 the response is flushed and timed when the handler returns; a
    handler that waits before writing, such as a long-poll, is not timed while it waits). When
    full, a newcomer displaces the connection idle longest, else an active one past 60 s, else the
    oldest connection of the network (/24 or /48 first, then narrower) holding the most anonymous
    connections, if the newcomer's own network would hold fewer even with it counted; a client at
    its own limit displaces its own.
  - **Pending:** a quarter of `-max-anon-conns` (at least 16; 256 by default), closed 15 s after
    accept; per client the larger of the two per-client limits (64 by default), so every node
    behind one address can reconnect at once. **Node address reserve:** a quarter of the pending
    slots (64) is kept for client addresses that hold a node-pool connection or held one within the
    last hour; other connections can't take those slots or displace their holders. Room for a
    newcomer comes from the network holding the most pending slots (widest prefix first), and
    within one address from a connection that has sent nothing before one in its handshake; a
    newcomer whose network would then hold more than the victim's is refused instead. Ties between
    two networks (/24 or /48) go against the one with the larger **pending history**: a count per
    network of pending connections it opened, halving every 10 minutes, from which a connection
    that reached its first request is taken off again by the share of 2 s it did not spend pending
    (a quick handshake counts next to nothing; one that took 2 s or more, or was closed while
    pending, counts in full). The history keeps the **262,144** networks counted most recently
    (`historyKeys = 1 << 18`, a pointer-free table keyed by a keyed hash). On a remaining tie the
    newcomer is refused, except that a connection pending for 5 s (`Idle/3`) or more gives way to
    anyone. **Per-owner node addresses:** an address counts as a node address for at most the last
    4 addresses of each node, and one owner's nodes together keep at most `max(reserve/4, 4,
    min(nodes with an address, reserve/2))` addresses (16 to 32 by default); past that the owner
    gives up the oldest address of its node with the most. The node addresses (address, node id,
    owner, time) are written to `<data>/node-addrs.json` (mode 0600, through a temporary file) every
    minute and at shutdown and read back at start (at most 4 MiB; a missing or damaged file means
    an empty reserve, logged).
  Per-client limits count an IPv4 address or an IPv6 /64, with twice as many for a /56 and four
  times for a /48 or an IPv4 /24; a 6to4 (`2002::/16`) or NAT64 (`64:ff9b::/96`) address counts as
  the IPv4 address it carries. A connection is refused (closed) only when a limit has no victim.
  Once a minute while a pool was full the server logs `connection pool full` with the counts.
  Accepted connections get TCP keep-alive after 60 s of silence. Lines net/http logs about clients
  are written with control characters escaped.
- **Mesh TLS certificate (normative):** a ClientHello with SNI
  `master.<mesh_domain>` (case-insensitive; `api.CoordinatorLabel = "master"`, 01) gets the coordinator's mesh certificate; every
  other SNI gets the `control_host` certificate below (`WithMeshCertificate` wraps the ACME or
  static certificate selection; an ACME challenge hello is unaffected). Profile (01): issued
  directly by the root for the single DNS name `master.<mesh_domain>`, subject
  `CN=master.<mesh_domain>, O=subspace`, EKU serverAuth, KeyUsage digitalSignature, validity
  `now − 5 min` to `min(now + 30 days, root NotAfter)`, fresh ECDSA P-256 key held only in memory
  (`master/ca/ca.go:509-543`, `master/coord/meshtls.go:19-54`). `master serve` issues one
  before listening (startup fails if the root can't be unsealed or signing fails); the hourly
  maintenance job issues a new one when ≤ 10 days (a third of the lifetime) remain. Each issue
  unseals the root briefly, writes nothing to the store (no audit row) and logs
  `issued mesh TLS certificate`. Every restart therefore changes the mesh certificate and key;
  nodes don't pin it, only the root.
- **Security-key attestation (opt-in; `master/cmd/master/attestation.go:17-84`,
  `master/cmd/master/main.go:268-269,332-337`).** `-attestation-roots FILE` names a PEM file of
  authenticator vendors' attestation root certificates (non-`CERTIFICATE` blocks skipped; at least
  one certificate, else startup fails); with it a newly registered key must come with `packed`
  attestation that chains to one of them (02), and its `kind` is recorded (§13.2.4).
  `-allowed-aaguids` lists authenticator models as UUIDs (32 hex digits, dashes optional,
  comma-separated); it is refused without `-attestation-roots`. Keys registered earlier are not
  re-checked, but the key-kind rule applies to them at sign-in (§13.2.4). Default: neither, so any
  key that verifies the user registers and `kind` stays empty.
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
  - Renewal: 30 days before `NotAfter`, but never earlier than when a third of the
    certificate's lifetime remains: `NotAfter − min(30 days, (NotAfter − NotBefore)/3)`
    (`core/acme/manager.go:280-283`). The manager re-checks at the renewal time but at least
    every 12 h (and at least 1 min apart); failures retry with backoff 1 min doubling to 1 h.
  - A TLS-ALPN-01 hello whose server name is not a DNS host name is refused before
    any lookup, and the name is quoted in the error (`core/acme/solver.go:95-104`).
  - Until a certificate exists, TLS handshakes for normal clients fail (`acme: no certificate
    yet for …`).
  - **(new) The ACME client talks only to the directory's origin** (`checkURL`,
    `core/acme/client.go:96-135`): every URL the server hands it (directory entries, `Location` headers,
    order, authorization, challenge and certificate URLs) and every redirect it would follow must
    have the directory URL's scheme and host (port included), compared without case, and no
    userinfo; otherwise the request is not sent (`acme: server sent a URL outside
    <scheme>://<host>: "<url>"`). At most 10 redirects. midway uses the same client (11).
- HTTP listener (default `:80`, only in ACME mode; `-http-listen ""` disables): serves
  `/.well-known/acme-challenge/` for HTTP-01 and answers every other request with **301** to
  `https://<control_host><request URI>`. Header read 5 s, request read 10 s,
  response write 10 s, idle 30 s, headers ≤ 16 KiB, and the same connection limits as the HTTPS
  listener (`master/cmd/master/listen.go:43-48`).
- `-dev`: plain HTTP on loopback, no TLS; the node API routes exist but every node call fails
  with 401 `node certificate required` (no TLS, so no client certificate); no mesh TLS
  certificate is issued at startup (the maintenance job still issues one, unused).

---

## 13.9 Background jobs (informative except where noted)

| Job | Where | Schedule | Effect |
|---|---|---|---|
| Intermediate rotation | `coord.RunMaintenance` (`master/coord/coord.go:349-402`) | At start, then hourly | For every tranche (relay included) whose newest intermediate expires within 30 days, or that has none: sign a new 90-day intermediate (capped at root expiry; new intermediates exclude all IP SANs, 01) and insert it (`ca.rotate`, actor `master:maintenance`). **Normative:** nodes' 7-day leaf certificates are capped at the intermediate's expiry, so a coordinator MUST rotate well before expiry. |
| Mesh TLS renewal | `coord.RunMaintenance` → `EnsureMeshTLS` | At start, then hourly | Issue a new mesh TLS certificate when none exists or ≤ 10 days remain (§13.8). Failure is logged (`mesh TLS certificate renewal failed`) and retried next hour. **Normative in effect:** enrolled nodes and relays can reach the node API only while a valid mesh certificate is served. |
| ACME renewal | §13.8 | | |
| Expiry instants | `coord.RunExpiries` (`master/coord/coord.go:404-438`, `core/policy/policy.go:179-205`) | at each instant; re-armed on every watched commit and at least hourly | At the first instant after now at which a pinhole's `expires_at`, an active route's `review_at` or an active node's `key_expires_at` passes, the live-state counter is raised (so every map version changes and every node long-poll wakes) and gate and relay long-polls are woken; logs `a pinhole, route review date or node key expired; sending new maps`. **Normative in effect:** a coordinator MUST send new maps (and gate and relay configurations) when such a deadline passes. |
| Session and link pruning | `auth.RunMaintenance` (`master/auth/maintain.go`) | At start, then hourly | Delete sessions past `expires_at` (and classical sessions once the cutoff has passed) and registration links that are used or expired, at most 500 rows per commit (`auth.prune`, actor `master:maintenance`). These tables are unwatched: no map changes. |
| Relay usage persistence | on each relay sync (`master/coord/relay.go:178-202`) | | Persist the report when it is the relay's first report since this process started, or ≥ 1 h since the last write, or its `day` or `cap_reached` changed and ≥ 1 min since the last write (`relay.usage`). `relayusage` is unwatched, so the write raises no map version and wakes no long-poll. |
| Long-poll wake-ups | node sync, relay sync, gate config | | Wake on every store commit that changes a watched table (§13.3.1), every change in live node state that maps carry (04, 08) and every expiry instant (above). |
| Journal rotation | on commit | when `journal` ≥ 16 MiB | §13.3.3: rotated files kept 30 days, at most 64. |
| Node address saving | `keepNodeAddrs` (`master/cmd/master/nodeaddrs.go:76-91`) | every minute and at shutdown | **New.** Writes the pending pool's node addresses to `<data>/node-addrs.json` (§13.8). |
| Backups | systemd timer `master-backup.timer` (12 §12.6.3) | daily (`OnCalendar=daily`, random delay up to 1 h, `Persistent=true`) | Not in-process. |
| Local backup pruning | `master backup` | each run | §13.3.4. |
| Alerts | none in the binary | | Account-level alerting is deployment tooling, not part of `master`. |

Expired pinholes, routes past review and nodes past `key_expires_at` remain in the store and
are treated as inactive whenever they are read; expired sessions and spent registration links
are deleted hourly. The expiry of entries
in `revoked_certs`, `node_certs`, `service_certs` and `retiredcerts` still raises no map
version: they drop out of `revoked_serials` in maps built after that instant (the coordinator's
cached view is rebuilt then, `master/coord/mesh.go:67-83`), which nodes receive with their next
map.

**Informative deployment notes (upstream `deploy/next/`, `scripts/deploy-next.sh`,
`docs/deploy-next.md`; none of this is part of the `master` binary or of this contract).** The live
next network runs `master`, one relay and `midway` on separate cloud instances, each with a data
volume that outlives the instance; hosts are reached through the cloud provider's session manager
only (no SSH port), binaries are built and copied by `scripts/deploy-next.sh` (10 §7.4), the KEK is
escrowed in a secrets manager and copied to `/etc/master/kek` (mode 0400, owner `master`) at install,
and `backup-upload` copies each backup to object storage. The installed `master.service` is ordered
after `time-sync.target` (12 §12.6.3).

**In-memory state (informative; all lost on restart):**

| State | Bounds | Where |
|---|---|---|
| Pending enrollments | 10-minute TTL; ≤ 10 waiting per IPv4 address or IPv6 /64, ≤ 40 per IPv4 /24 or IPv6 /48, **(new)** ≤ 160 per IPv4 /16 or IPv6 /32 (an *allocation*; 6to4/NAT64 as the IPv4 they carry), and ≤ 1000 in total. At an address or network cap the oldest waiting request there makes room only once 2 minutes old, else 503. **(new)** At the allocation cap, the oldest request of the network (then address) holding the most there makes room at any age for a newcomer whose own network would then hold fewer, else (failing that) a request past 2 minutes, most-represented first. At the total cap, a collected approval goes first, then the oldest request of the allocation (then network, then address) with the most waiting requests, at any age if the newcomer's own would hold fewer, else one past 2 minutes. One per identity key; approved ones kept (marked collected) until pruned, to answer a repeated approval (02 §3.4–§3.5, §5.2) | `master/coord/enroll.go:35-68,212-446` |
| WebAuthn ceremonies | ≤ 10 000 started without a session, ≤ 16 per client address, ≤ 64 per /24 or /48, ≤ 8 per signed-in user (02) | `master/auth/ceremony.go:31-42` |
| Pending SSH touch approvals | 3-minute TTL; ≤ 16 per calling node, the oldest dropped (09) | `master/coord/ssh.go:29-42,288-307` |
| SSH touch windows | keyed by the hash of a random `window_token` handed to the touching caller, for (source node, target node, login), ending 10 min after the touch (no sliding), ≤ 16 open per source node (09) | `master/coord/ssh.go:34-43,62-170` |
| Rate-limit buckets | per node: renew, host cert, service cert, SSH cert, sync, map builds, report changes, relay sync, gate config, release and release file, and changes of session token or client version; per owner: report changes of all the owner's nodes; per address and network: enroll start (tiered, 02 §3.6) (≤ 20 000 keys each, 03 §3.1); web: ceremony starts per address and network (≤ 50 000 keys), changes and asks per user (≤ 100 000 keys each; 02 §7.6); LRU eviction | `master/coord/limits.go:20-76`, `master/web/web.go:65-85,162-165` |
| Live node state | endpoints, public address, ports, observations, NAT, mapped, last seen, version, datapath, session token (`instance`). Changes wake waiting syncs once per 500 ms | `master/coord/coord.go:124-144,192-194` |
| Last report and last sent map per node | for syncs that name their report by hash and for not re-sending unchanged maps (03) | `master/coord/coord.go:600-621`, `master/coord/limits.go:107-144` |
| Problems raised (`UNHEALTHY`) | by kind; kept until restart (§13.6.1) | `master/coord/coord.go:209-244` |
| Mesh TLS certificate and key | one; re-issued at start | `master/coord/meshtls.go` |
| Connection pools | per listener (§13.8): pending, anonymous and node connections; per-network pending history (≤ 262,144 networks); node addresses (≤ 16,384 kept, also saved to `node-addrs.json`); accept-rate buckets (≤ 16,384 keys) | `core/ratelimit/conn.go:142-168,525-527,621-624`, `core/ratelimit/history.go:11-47` |
| Journal cache | newest 2048 journal entries | `master/store/journal.go:273-296` |

After a restart every rate limit is reset, every pending enrollment, touch approval and touch
window is forgotten (polls get 410), and live node state starts empty; only the pending pool's
node addresses come back from `node-addrs.json`. A coordinator holds back maps for nodes that already hold one (`known_version` ≠ 0) during its
first 5 s (`DefaultStartHold`, `master/coord/coord.go:184-187`, `master/coord/nodeapi.go:246-253`),
so that each gets one map built after the others have reported (03).

**Map versions across restarts:** the network-map version is
`store watch seq + live-state counter` (`master/coord/coord.go:633-640`; §13.3.1). The live-state
counter starts at the process start time in Unix milliseconds (`master/coord/coord.go:202-208`), and
the long poll answers whenever the current version differs from the version the node is up to date
with (`master/coord/nodeapi.go:281-283`), so nodes holding a pre-restart map get the current one at
once. A replacement coordinator MUST answer on any version difference and SHOULD keep versions
increasing across restarts. See 03 §5.5.

---

## 13.10 Address and subnet allocation (normative in effect)

- **Tranche subnet** (`db.FreeSubnet4`, `master/db/db.go:998-1034`): without `-subnet`, the first /16 inside
  the mesh IPv4 prefix (scanning upward from its base address in /16 steps) that overlaps no
  existing tranche's `subnet4`. Fails if the mesh prefix is smaller than /16. An explicit subnet
  must be a canonical IPv4 prefix inside `mesh_cidr` that overlaps no other tranche.
- **Node IPv4** (`coord.AllocIP4`, `master/coord/coord.go:473-516`): round robin over the tranche's host addresses, so that a deleted or demoted
  node's address — which peers may still hold flows or rules for — is not handed to the next
  node:
  1. `p` = the tranche's `subnet4` (masked); a prefix longer than /30 → `tranche "<t>" has no
     host addresses`. Host addresses are those in `p` other than the network address and the
     broadcast (last) address.
  2. Start from the tranche's `last_ip4`. If it is absent, start from the
     highest host address of `p` currently used as any node's `mesh_ip4`. If the start is not a
     host address of `p` (or nothing is used), start from the network address.
  3. Step to the next address, wrapping from the broadcast address to network + 1, at most once
     around all host addresses; take the first one that is not any node's `mesh_ip4` (all
     tranches). None → `tranche "<t>" has no free addresses`.
  4. Store the chosen address as the tranche's `last_ip4` in the same transaction.

  Example: in `10.96.0.0/16`, nodes at `.0.1` and `.0.2` (cursor `.0.2`); `.0.2` is deleted; the
  next node gets `10.96.0.3`, not `.0.2` (`master/coord/limits_test.go:302-329`). Used at enrollment
  approval and by `node demote`. The relay tranche has no addresses.
- **IPv6**: not allocated in v0.6.0-next (`mesh_ip6` stays empty; `subnet6` is never set).
- Exit nodes get no extra address: clients reach the internet through the exit's mesh IPv4 as a
  WireGuard peer (05 §12).

---

## 13.11 Host `.env` (normative for a drop-in coordinator host)

Source: `core/dotenv/dotenv.go`, `master/hostenv/hostenv.go`, `master/db/init.go:42-73`.

Path: `-env`, default `/etc/master/.env`. A missing file means all defaults. `master serve` refuses
to start on a `.env` that group or others may write, or that belongs to neither root nor the user it
runs as (§13.5 step 0). The live next network's `.env` holds `MASTER_KEK_FILE=/etc/master/kek` only
(mode 0640, group `master`; `deploy/next/install-master.sh:36-40`).

Syntax (no shell semantics):
- Lines are split on `\n`; a trailing `\r` is dropped; each line is trimmed. Empty lines and
  lines whose first non-blank character is `#` are skipped (no inline comments).
- Otherwise `KEY=VALUE`, split at the first `=`; key and value are trimmed. Keys match
  `[A-Z_][A-Z0-9_]*`. One pair of matching surrounding `"` or `'` is removed from the value;
  nothing else is interpreted (no escapes, no expansion, no `export`).
- Errors (with line number): no `=`, invalid key, duplicate key, a line over 4096 bytes.

| Variable | Default | Meaning |
|---|---|---|
| `MASTER_CLASSICAL_AUTH_SUNSET` | `2027-06-30` | Last UTC day on which classical (ES256/EdDSA) credentials may sign in. Must be a valid `YYYY-MM-DD` date that round-trips exactly; otherwise the coordinator refuses to start. Cutoff = 00:00:00 UTC on the following day. |
| `MASTER_KEK_FILE` | `/etc/master/kek` | KEK path; empty value is an error. |

(`master/hostenv/hostenv.go:18-25`.) The `HYPERSPACE_*` names of v0.5.x are not read: in a `.env`
carried over they are unknown variables. Unknown variables are reported (warning) and ignored. The values are read at startup only.
On each start, if the sunset differs from `hoststate.classical_auth_sunset`, the new value is
written (commit `host.env`), leaving an audit record of the change. These settings cannot be
changed through any host command or the web UI.

---

## 13.12 Docs vs code (v0.6.0-next)

- Note: docs/spec.md (not rewritten for branch `next`) still names the coordinator `hyperspace`
  and the gate `zeropoint`, its data model still lists `roles[admin|member]` (spec §3), and its
  mesh TLS name is `hyperspace.<mesh_domain>`; the code has `master`, `midway`, the four roles of
  §13.2.3 and `master.<mesh_domain>`. `docs/deploy-next.md` describes the new deployment.
- Note: `master user add -role service` prints "enroll its nodes with a token"; there is no
  token enrollment at `fded081` (§13.6.2).
- Note: `master/identity` defines a role matrix (`Can`: network settings, admin management,
  release approval and recovery for superadmins; users, nodes, policy and edges for admins;
  a release-publishing capability for one service account) and the role-change quorum of
  §13.2.3; at `fded081` no code path calls `Can` or `CheckRoleChange`, so none of it is enforced.
  Only the key-kind rule (`SignInAllowed`) is.
- Note: docs/spec.md §3 lists `user delete` (blocked while nodes exist), groups and
  `user key list|revoke`; v0.6.0-next has none of these commands (§13.6). (`user reset-keys` removes
  all of a user's keys at once.)
- Note: docs/spec.md §3 says the credential `pq` flag is derived from `cose_alg`; v0.6.0-next accepts
  no PQ algorithm, so every credential and session is classical.
- Note: docs/spec.md §0 says `.env` is re-read on SIGHUP; v0.6.0-next reads it only at startup.
- Note: docs/spec.md §3d says intermediates rotate "about 30 days before expiry"; v0.6.0-next checks
  hourly and rotates when under 30 days remain.
- Note: docs/spec.md §3 data model lists `last_seen` and node `datapath` updates on check-in;
  v0.6.0-next keeps last-seen and check-in values in memory only.
- Note: docs/spec.md §3a/§5 says mutating admin commands need step-up; v0.6.0-next host commands
  don't.
- Note: docs/spec.md §3 (storage) says older stores move their audit rows to `journal.000000`;
  the code also moves SSH-log rows there, and `journal.000000` counts as a rotated file, so it is
  deleted like the others (once it is past the newest 16 and 30 days old, or past the newest 64).
- Note: docs/spec.md §3 (storage) says backup = snapshot + "the newest 64 MiB of the journal";
  v0.6.0-next includes whole files only (the current file always, then rotated files while the total
  stays ≤ 64 MiB).

## 13.13 Open questions

- `credential.status = retired` and `flagged` have no clearing or retirement path in v0.6.0-next;
  a replacement may add one without affecting interop.
- Roles can't be changed after `user add` and users can't be deleted; whether the
  `master/identity` quorum rules (§13.2.3) will be wired to host commands, the web UI or both is
  not decided at `fded081`.
- With `-attestation-roots` set, existing keys (empty `kind`) stop signing in superadmins and
  admins, and without `-allowed-aaguids` no new key qualifies either (§13.2.4); whether this is
  intended (an operator must re-register hardware keys, listing their AAGUIDs) is not documented.
  The live next network does not pass `-attestation-roots` (`deploy/next/install-master.sh:53`).
- `scripts/release.sh` and `scripts/deploy-next.sh` take the version from `git describe --tags
  --always --dirty` (`scripts/release.sh:164`, `scripts/deploy-next.sh:43`), so next builds report
  `v0.5.14-<n>-g<commit>`; the coordinator refuses or blanks malformed versions reported by nodes
  (02 §3.4, 03 §5.3) but otherwise enforces no format beyond what 10 describes. The version gates
  that still compare against `v0.5.8` (`-withhold-from-old-clients`, `master status`) see every
  next build as newer.
- `node delete` keeps the node's certificates revoked (§13.2.15); docs/spec.md doesn't mention it.
- The journal is not fsynced per commit; its durability rests on the log until the next
  snapshot. A replacement that keeps the audit trail elsewhere needs an equivalent guarantee
  (the audit trail is normative per spec §3), but the exact mechanism is not.
