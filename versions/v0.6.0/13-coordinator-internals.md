<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 13. Coordinator internals

Release: **v0.6.0** (upstream commit `3724ec6`, tag `v0.6.0`, branch `main`). Citations are `path:LINE`
relative to commit `3724ec6` (tag `v0.6.0`). Copyright (c) 2026, Mirae Research.

**Changes in v0.6.0 in this chapter** (upstream `v0.5.22..v0.6.0`, 10 commits; README §4). No table, field or
record changed, there is no migration, and going back is possible as before (§13.5 "Downgrade"). What is new:

- **Opening after a power cut:** damage in the unsynced end of the audit journal is mended from the log where the log
  has all of it (§13.3.3, §13.3.5). `master status` says when journal rows are missing or damaged (§13.6.1).
- **Commits:** a commit whose journal rows can't be written has not failed; the ones after it are refused (§13.3.1).
- **Backups** are written whole or not at all, need twice their size free, and leave out damaged journal records
  (§13.3.4).
- **Restore** is put together beside the store and moved into place last; it ends every session and registration link,
  and passes over addresses that may have been given out since the backup (§13.3.4, §13.10).
- **Listeners:** what counts as an open request, a pace for the bytes of connections outside the node pool, 224 header
  fields, a stop that ends long polls at once, and the same paces on port 80 (§13.8). Failed handshakes are logged once
  a minute per client (§13.9.2).
- **ACME:** a certificate that can't be stored is served, and the account's URL is logged (§13.8).
- **Limits:** whole maps and release files per owner, one long report per node at a time (03 §3.1, §5.3).

**Changes in v0.5.22 in this chapter** (upstream `v0.5.21..v0.5.22`, 11 commits; README §4). Nothing on disk changed:
no field, table, record or migration, and going back is possible as before (§13.5 "Downgrade"). What is new:

- **Certificates on record** are bounded, per node and per owner; past the bound no further service certificate is
  issued (§13.3.7).
- **Journal budget:** service certificates and renames that a user's nodes ask for count against a third budget, of
  their own; SSH host certificates are limited per owner (§13.3.6).
- **Owners' renames:** two at once and then one a day per node, 120 at once and then one every 2 hours per owner, and
  only while the certificates a rename revokes can be issued again (§13.6.4).
- **`node demote`** refuses a move after which the node would answer for one more record's short name, unless
  `-force` is given (§13.6.4). **A route's `jail`** lasts at most 876000h (§13.2.10, §13.6.7).
- **HTTPS listener:** 16 KiB of request headers, frames of 16 KiB, 4 HTTP/2 streams on a connection without a node's
  certificate, and a pace for requests outside the node pool (§13.8). Every route is in one table with who may call it
  (§13.8).
- **ACME:** a certificate that has ended or not begun does not replace a valid one, and a stored one that is
  due but valid is served from the start (§13.8).
- **Memory** the server may use (§13.9.1), and **log lines** held to one an hour (§13.9.2).

**Changes in v0.5.21 in this chapter** (upstream `v0.5.20..v0.5.21`, 8 commits; README §4). Nothing
on disk changed in form: no field, table or record. §13.2.13, §13.6.10: a rotation of the relay
ticket key with `--overlap 0` stores no `not_before`, and a new ticket key is always the newest by
`created_at`. §13.6.4, §13.6.5, §13.6.7: a time given in days is at most 36 500 of them. §13.8: what
the ACME client takes for a directory and for a certificate, and when it asks again; a client
certificate chain has at most four certificates (01 §5.1).

**Changes in v0.5.20 in this chapter** (upstream `v0.5.19..v0.5.20`, 8 commits; README §4). Nothing on disk, in the store, in a host command or in a
timer changed. `master install` prints a complete `init` command ([12 §12.3.5](12-local-interfaces.md)), and docs/spec.md
was corrected on two points this chapter had listed (§13.12).

**Changes in v0.5.19 in this chapter** (upstream `v0.5.18..v0.5.19`, 112 commits, 14 of them merges;
README §4). **On disk nothing changed in form:** the frames, the log, the snapshot, the journal, the
backup format and the set of tables are those of v0.5.18, and there is no migration. One row has a new
optional field, `policy.node_names` (§13.2.14). Going back is possible as before (§13.5 "Downgrade").
What is new:

- **Node names and DNS records:** a new node name that would answer for the short name of an operator's
  record is refused (§13.2.8, §13.2.16, §13.6.4; the rule is in 04 §5.1); `dns set|add|remove` and
  `status` name the nodes that do so already (§13.6.1, §13.6.11).
- **`policy set`** refuses a file in which a node name means another node than when the policy was last
  set, unless `-moved` is given, and lists the nodes the policy names for the first time (§13.6.6).
- **An approval counts only if it still stands at the commit:** the user active, the key usable
  (§13.3.2; 02 §6.11).
- **Names asked for on the account page** are limited per user (§13.6.4, §13.9).
- **Releases:** the newest four are kept, with deltas to the one on offer, which a new background job
  makes (§13.6.9, §13.9; 10 §5.4).
- **Memory and load** *(informative)*: rows are kept decoded and shared by their readers (§13.3.1); a
  commit has only those maps built again that it may show in, and who a node's peers are is carried from
  one snapshot of the store to the next (§13.9; 04 §7.6); the maps last sent are kept, 64 MiB at the
  most, for nodes that take changes (§13.9; 03 §5.8).

**Changes in v0.5.18 in this chapter** (upstream `v0.5.17..v0.5.18`, 65 commits; README §4). **Data model** (optional fields, no migration): `node.held_names` (§13.2.8), `tombstone.held_names` and `tombstone.owner_user_id` (§13.2.18): a name a rename or a deletion freed is kept from other owners' nodes for 24 h (00 §5.2). **Deployment variables:** a `relay_domain` being set may not lie inside `webauthn_rp_id` (§13.1, §13.6.10). **Host commands:** new `fingerprint` (§13.6); `policy set` reads strictly and refuses `ssh_as` on a rule without tcp/22, and `master serve` warns about a stored policy that would now be refused (§13.5, §13.6.6). **Limits:** SSH certificates issued to one owner's nodes together (§13.3.6). **Map building:** who a node's peers are is worked out once per snapshot of the store, and a waiting sync builds a map only for a change that can show in it (§13.9; 03 §5.4). **Sign-in:** see 02 §6.6, §7.2. `master serve` makes itself undumpable on Linux (§13.5).

**Changes in v0.5.17 in this chapter** (upstream `v0.5.16..v0.5.17`, six commits; README §4). §13.2.1: a node's row is validated for the form of its name only (`LabelSyntax`); tranche, group and route rows still check the reserved list on every write. The coordinator's version gate for peer caps is `release.Since` (03, 04).

**Changes since v0.6.0-next in this chapter:** `gate_domain` can be changed after init
(`master config set gate_domain`, §13.1, §13.6.10); the reserved labels are `_midway` and `midway`
in place of `_zp` and `zeropoint` (§13.2.1, with a note on rows already stored as `midway`); two
error texts name midway instead of zeropoint (§13.2.10: `a route needs exactly one gate: a
midway node or the gate tranche`; and the refusal to move a node into a gate tranche, `nodes
can't be moved into a gate tranche; enroll midway hosts there fresh`, `master/db/db.go:1062`).
Those were in upstream `2b5e305`. The commits after it add, in this chapter, what follows.
"Round 9" below means the untagged commits between `2b5e305` and the tag `v0.5.15`; v0.5.15
itself is the node rename; the commit that makes v0.5.16 (punch calls, 07) changes nothing in
the coordinator.

- **`hardware_keys`** (`enforce` | `warn`), a stored setting that says whether superadmins and
  admins are held to attested hardware keys; it replaces "the rule is on wherever `master serve`
  has attestation roots" (§13.1, §13.2.3, §13.2.4, §13.4, §13.5, §13.6.1, §13.6.2, §13.6.10,
  §13.6.12, §13.8);
- **a store that refuses to open** when its newest commits can't all be read back, and
  `master repair` (§13.3.3, §13.3.5); **a daily budget of journal bytes per user** (§13.3.6);
- **held addresses**: the mesh address a node left by deletion or demotion is given to no other
  node for 24 h (`node.held_ip4`, `tombstone.held_ip4`; §13.2.8, §13.2.18, §13.10);
- **node names**: a new node can't be named like a top-level domain; relays may (§13.2.1,
  §13.2.8);
- **`master init`** has no built-in domains: `-control-host`, `-mesh-domain` and `-gate-domain`
  are required, and `-hardware-keys` is new (§13.4);
- **one rename** for admins, nodes and owners (`coord.RenameNode`), with the store's refusals
  worded (§13.6.4; the node call is in 03, the account page in 02);
- new bounds on connection pools and in-memory tables (§13.8, §13.9).

The frame, log, snapshot, journal and backup formats and the table set are unchanged. Three
rows gained optional fields (`config.hardware_keys`, `node.held_ip4`, `tombstone.held_ip4`) and
the audit log two actions (`config.hardware_keys`, `store.accept-loss`). A `master` of v0.5.15 or later
opens a v0.6.0-next store, or one written at `2b5e305`, and restores such a backup as they are
(what its first start records is in §13.5); what an older `master` makes of a newer store is
in §13.5 ("Downgrade").

The coordinator binary is **`master`** (it was `hyperspace` up to v0.5.14): host commands are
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
| **Normative** | A coordinator MUST behave this way for v0.6.0 clients, relays and midway to work and for the mesh to keep its security properties (e.g. validation rules, tranche ceilings, relay tranche shape, key lifetimes nodes rely on). |
| **Normative (data-compat)** | Required only for a coordinator that must open an existing v0.6.0 store directory or restore a v0.6.0 backup (same root CA and coordinator identity, so nodes need not re-enroll). |
| **Informative** | How v0.6.0 is built; a replacement MAY differ. |

**No compatibility with stores of v0.5.14 and earlier** (the *old generation*: v0.5.15 and later
are releases of the redesign although their numbers follow on, 00 §1; this chapter says
"old-generation" for a store, backup or coordinator of v0.5.14 or earlier). The store and backup
*formats* are unchanged from v0.5.12,
but `master` cannot use an old-generation store or backup: its `coordinator-identity` key is sealed as an
Ed25519 seed, which `master` can't parse as a suite-tagged key, so opening the store fails (§13.5).
The live next network was initialized fresh (`master init`); every node enrolled again.

A coordinator that is initialized fresh does not need the store or backup formats, but it
does need every validation and cross-row rule in §13.2, because clients and relays assume
them (e.g. relays never appear as peers; node names are unique mesh-wide; a node's keys never
change).

---

## 13.1 Deployment configuration (normative)

Source: `core/validate/validate.go`, `master/db/db.go:353-469`.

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
| `hardware_keys` | `enforce` \| `warn`, omitempty | **New (round 9).** Whether the hardware-key rule for superadmins and admins (§13.2.4) refuses anything. Not a deployment variable: it is a field of the row beside them (`master/db/db.go:354-388`). Absent in a store written before the setting existed, until `master serve` records one at its next start (§13.5); while absent the rule refuses nothing. |

(`ConfigRow` embeds `validate.Deployment`, so its fields are flattened into the row.)

`Deployment.Check` (there is no override; failures are reported together, except that if any
rule-1 domain check fails only those errors are reported, and `mesh_cidr` reports only its first
problem; `core/validate/validate.go:159-209,247-274`):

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
8. **(v0.5.18; `CheckNewRelayDomain`, `core/validate/validate.go:211-223`)** A `relay_domain` that
   is **being set** (the write changes it) is not within `webauthn_rp_id`: else `webauthn_rp_id
   "<rp id>" must not contain relay_domain "<domain>"`. Rule 4 holds the mesh and gate domains
   to the same on every write; this one is applied only to a change of `relay_domain`
   (`master/db/db.go:447-451`), so a deployment whose stored `relay_domain` lies inside its RP ID
   goes on working through every other write. (A relay serves HTTPS under its name on a host
   trusted less than the master; a page under the RP ID could ask users' keys for assertions in
   the master's name.)

"Within" is case-insensitive: `name == domain` or `name` ends with `"." + domain`.

Immutability (`master/db/db.go:431-468`): once written, every field except `relay_domain` and
`gate_domain` is fixed; a write that changes another fails with `deployment variables other than
relay_domain and gate_domain can't be changed yet`. `master config set relay_domain|gate_domain`
is the only change path (§13.6.10). **`gate_domain` became changeable after v0.6.0-next** (upstream
`2b5e305`); v0.6.0-next refused it.

`hardware_keys` (`master/db/db.go:366-381,424-428,461-465`): a value other than `enforce` or
`warn` fails row validation (`hardware_keys "<v>": want enforce or warn`); it may be changed
between the two at any time (`master config set hardware_keys`, §13.6.10) and takes effect with
the commit, because every use reads the stored row (§13.2.4); once recorded it can't be removed
(`hardware_keys can't be unset once recorded`: a writer that rebuilds the row without the field
is refused, since an absent value reads as "not enforced"). `master init` writes it (§13.4).

A write that changes `gate_domain` MUST also be refused while any DNS record's `name` (§13.2.16)
is the new domain or a parent of it: `dns name "<name>" would override the gate domain <domain>;
delete it first` (`master/db/db.go:452-460`). This is the same rule a new DNS record is held to
against the stored `gate_domain`, applied from the other side.

The serving process reads the deployment variables once, at start
(`master/cmd/master/main.go:250-255`); a change of `gate_domain` reaches gate configurations and
the sign-in page at the next start (11 §2.4). The root CA is not reissued (01 §3.1).
`hardware_keys` is the exception: it is read from the store wherever the rule is applied, so a
change needs no restart.

---

## 13.2 Data model (normative)

Source: `core/model/model.go`, `master/db/db.go`, `master/ca/ca.go:76-86`,
`master/store/schema.go:447-474`.

All rows are stored as Go `encoding/json` of the types below; unknown fields in stored rows
are ignored on load (`json.Unmarshal`). Times are `time.Time` (RFC 3339 with nanoseconds,
UTC as written by the store clock). `[]byte` is standard base64. `netip.Prefix`/`netip.Addr`
are text forms; an `omitzero` address or prefix is omitted when invalid/zero.

### 13.2.1 Identifiers and name rules

- **Row ids** (`db.NewID`, `master/db/db.go:403-410`): 16 random bytes, base32 standard alphabet, no
  padding, lowercased: 26 characters `[a-z2-7]`. Fixed ids: `deployment` (config), `host`
  (hoststate), `policy` (policy). Relay and relay-usage rows use the node id. Registration links
  use the hex SHA-256 of their token. Audit rows use the sequence number formatted `%020d`;
  SSH-log rows a random request id.
  Store ids must be non-empty and contain no `NUL` or `/` (`Put`, `master/store/schema.go`).
- **Label** (`validate.Label`): 1–63 bytes of `a-z`, `0-9`, `-`, no leading or trailing `-`,
  and not reserved. Used for node, tranche, route host and group names (and relay names in
  `relay enroll`).
- **Reserved labels** (`core/validate/validate.go:18`): `www`, `api`, `relay`, `_acme-challenge`, `_midway`,
  `master`, `subspace`, `midway`, `localhost` (case-insensitive). The step after v0.6.0-next (upstream `fded081`..`2b5e305`) put `_midway` and
  `midway` in place of `_zp` and `zeropoint`; `hyperspace` stopped being reserved in v0.6.0-next. Only
  the built-in relay tranche may be named `relay` (its validation skips `Label`).
  **Interop note (changed in v0.5.17):** `Label` is part of the own validation of tranche, group
  and route rows, which the store runs on every commit that changes the row
  (`master/store/schema.go:162-173,396-422`), so a tranche, group or route stored as `midway`
  before the label was reserved can be read but not changed under that name. A **node** row is
  validated with `LabelSyntax` (`core/validate/validate.go:77-94`; `core/model/model.go:544-551`),
  the form without the reserved list: reserved names are refused where a node takes a name
  (enrollment, rename, `checkNewNodeName`, `master/db/db.go:1100-1115`), and a node that holds one
  keeps it through every write, its certificate renewal included. At v0.5.16 such a node could
  not renew (00 §5.2 has what that did to the reference deployment's gate). A replacement
  coordinator MUST keep such a node usable, SHOULD keep such tranche, group and route rows
  usable, and MUST NOT lose them.
- **Node names** (`validate.NodeName`): a new node name is a Label that is not one of
  `wpad`, `isatap`, `autodiscover`, `autoconfig`, `local`, `localdomain`, `broadcasthost`,
  `ip6-localhost`, `ip6-loopback`, `ip6-localnet`, `ip6-allnodes`, `ip6-allrouters`, and not a
  tranche's name (§13.2.8); a new tranche's name is not a node's (§13.2.7).
  **New (round 9): not a top-level domain either** (`validate.IsTLD`,
  `core/validate/validate.go:32-46`, `core/validate/tld.go:11-42`): the name, compared without
  case, must not be a top-level domain of the public DNS root zone (the list IANA publishes as
  `tlds-alpha-by-domain.txt`, lowercased; upstream embeds the copy of version `2026121000`,
  1435 names, punycode `xn--…` ones included, `core/validate/tlds.txt`) nor one of `internal`,
  `lan`, `home`, `corp`, `intranet`, `private`, `local`, `localdomain`, `localhost`, `test`,
  `example`, `invalid`, `onion`, `alt`. Refusal: `name "<n>" is a top-level domain, and names
  under it would lead to this node: pick another, such as <n>-1`. (A node named `com` in a search
  domain would answer for every `X.com` a resolver retries as `X.com.<tranche>.<mesh_domain>`;
  search domains are in 04 §5.) Like the reserved names this is checked for new names only: a node that already holds
  such a name keeps it. A replacement coordinator MUST refuse at least the names on the list
  current when it is built and SHOULD keep the list current; the lists of two coordinators need
  not match for anything to interoperate.
  **Relay names** (`validate.RelayNodeName`, `core/validate/validate.go:48-62`): a node in the
  relay tranche is held to the Label rule and the twelve reserved names only; a top-level
  domain's name (`aws`) is allowed there, because a relay is in no node's map and has no name in
  the mesh DNS, and nodes never move into or out of the relay tranche (§13.2.8).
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
is 1701 bytes and the `coordinator-identity` key is a suite key (§13.2.13). New row fields since
`2b5e305` (round 9), all optional: `config.hardware_keys` (§13.1), `node.held_ip4` (§13.2.8) and
`tombstone.held_ip4` (§13.2.18); in v0.5.18 `node.held_names`, `tombstone.held_names` and
`tombstone.owner_user_id`; in v0.5.19 `policy.node_names` (§13.2.14). Journal tables can have no
unique keys, foreign keys or row checks (`master/store/schema.go:118-122`).

**Unwatched tables (`master/store/schema.go:67-77`, `master/db/db.go:499-507`).** A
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
role means at `3724ec6`:

- **superadmin**: everything an admin may; the first user (`master init`) is one. Its nodes'
  owner may SSH to every node as any login without a policy grant and without a touch when the
  source node is in a level-0 tranche that is neither exposed nor a gate
  (`core/policy/policy.go:385-395`; 04, 09). While
  `hardware_keys` is `enforce` (§13.1), a superadmin registers and signs
  in with **hardware** keys only (§13.2.4).
- **admin**: approves relay enrollments, is accepted by `recover` (§13.6.2), is counted by the
  classical-auth sunset check (§13.5). Held to hardware keys as a superadmin is
  (`identity.NeedsHardwareKey`, `master/identity/identity.go:113-118`;
  `identity.Settings.AdminPasskeys` would allow passkeys; nothing sets it at `3724ec6`).
- **user**: an ordinary person; signs in with any key that verifies.
- **service**: a service account. It never signs in: no registration link can be issued for it
  (`"<u>" is a service account: service accounts never sign in`), an existing link for it is
  invalid, and an assertion by one of its keys fails sign-in (`master/auth/auth.go:226-234,282,746`).
  Its nodes can't use an exit node and it can't be named in `node exit` (§13.2.8, §13.6.4).

`master/identity` also defines the role-change rules (`CheckRoleChange`,
`master/identity/identity.go:210-242`): a change that makes, unmakes or removes a superadmin
needs two distinct superadmins' approvals once two exist (the target's own touch never counts),
any change about an admin needs superadmin approval, and the last superadmin can't be demoted or
removed. **At `3724ec6` nothing calls these rules:** there is no role-change or user-delete
command, a role is set only by `master user add -role` (§13.6.2), and `master user suspend` will
suspend the last superadmin.

Cross-row (`checkUser`, `master/db/db.go:872-893`): the service user `svc-relay` must have roles exactly
`["user"]` (not `service`; error text `svc-relay is a service user: member only, never admin`); a
tranche in `enroll_tranches` must be the relay tranche if and only if the user is `svc-relay`.

Transitions: `active` ⇄ `suspended` (host `user suspend`/`user resume`). There is no delete.
A suspended user's nodes are inactive (§13.2.8), and the user cannot get a registration link.
Suspending a user deletes the user's sessions and marks the user's unused
registration links used, in the same commit, so resuming revives neither
(`master/hostctl/commands.go:1041-1047`, `master/auth/auth.go:243-268`).

One user owns at most **100** nodes (`model.MaxNodesPerUser`, `core/model/model.go:355-356`): the store refuses a node insert or a change of owner that would leave the new owner
with more (`user "<u>" already owns 100 nodes, the most one user may; delete one first`,
`master/db/db.go:1034-1042`). Relays count against `svc-relay` the same way.

`svc-relay` (`db.RelayServiceUser`): created on demand when an admin approves the first relay
enrollment (`master/coord/relay.go:153-171`), with display name `relay service user (no sign-in)`,
`["user"]`, `enroll_tranches` = [relay tranche]. It can never hold credentials or
registration links (`master/db/db.go:517-520,611-614`).

### 13.2.4 `credential`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `user_id` | string | Required. |
| `rp_id` | string | A Domain, or exactly `localhost` (dev mode). |
| `credential_id` | bytes | 1–1023 bytes. |
| `cose_alg` | int | `-7` (ES256) or `-8` (EdDSA); no PQ algorithm is accepted in v0.6.0 (`IsPQAlg` is always false). |
| `public_key` | bytes | COSE_Key, non-empty. |
| `aaguid` | bytes, omitempty | Empty or 16 bytes. |
| `kind` | `hardware` \| `passkey`, omitempty | **New.** Decided once, at registration, and kept. Set only while `master serve` has attestation roots (§13.8): `hardware` when the key's `packed` attestation chains to a configured root, **the attestation certificate itself names the model** (its AAGUID extension, equal to the AAGUID in the authenticator data; 02), the key's backup-eligible flag (BE) is clear and its AAGUID is on the list of approved models (`-allowed-aaguids`, `-allowed-aaguids-file`); `passkey` otherwise, which includes a key that sent no attestation or one that chains to no root (`identity.Classify`, `master/identity/identity.go:83-94`; `master/auth/auth.go:494-502`). Empty when the server has no roots (nothing was checked). Not validated by the store. Whether the owner's role may use the key is a separate question, below. |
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
`retired` exists in the schema but v0.6.0 never sets it: the classical-auth sunset is enforced at
sign-in time instead (§13.11). There is no command to clear `flagged`.

**The hardware-key rule** (rewritten in round 9; `master/auth/keyrule.go:16-140`,
`master/identity/identity.go:113-118`). A key *falls short* for its owner when the owner's role
is `superadmin` or `admin` **as it is now** (not as it was when the key registered) and the
key's `kind` is not `hardware` (so `passkey` and the empty kind both fall short). Whether falling
short is *refused* is the stored setting `hardware_keys` (§13.1), read at each use:

| `hardware_keys` | A key that falls short |
|---|---|
| `enforce` | is refused everywhere a key is used (list below) |
| `warn` | is accepted; each registration and each sign-in (`auth.login`) of a superadmin or admin with such a key is logged as a warning, and start-up and `master status` name the accounts the rule would refuse (§13.5, §13.6.1) |
| absent (a store no server of v0.5.15 or later has started on) | is accepted, as under `warn` |

Under `enforce` a coordinator MUST refuse a key that falls short, at each of these points:

- **at registration** through a link and when a key is added on the account page: in the
  commit that would store the credential (`credential.register` / `credential.add`); nothing is
  stored, and a registration link is not consumed. The refusal is `this account signs in with
  hardware security keys of an approved model only, and this key is not one (synced passkeys,
  keys built into a phone or computer and other models are not accepted)`;
- **before a registration for a superadmin or admin begins**, when the server could recognise
  no hardware key at all (no attestation roots, or no approved model), so that nobody touches a
  key for a registration that can only fail: `this account needs a hardware security key of an
  approved model, and this server has no approved models yet; ask its operator`;
- **at sign-in and at every bound assertion** (step-up, approvals), after the signature has
  verified and the assertion's checks on the account have passed (the key and the user are
  active, the user is not a service account, the assertion is for this user), and before the
  flagged and classical-sunset checks, with the first text above. It is therefore told only to a
  caller who holds the key (`master/auth/auth.go:711-760`);
- **in a live session**: a session whose key could not sign its user in now is not a session
  any more (`master/auth/auth.go:845-856`). Sessions therefore end at the commit that sets
  `enforce`, and would end when a user became an admin (the rule goes by the role stored at the
  time of use; v0.6.0 itself has no command that changes a role, §13.2.3);
- **for what an earlier touch still covers**: an SSH touch window, or an approved SSH touch not
  yet collected, made with a key that no longer signs its owner in issues nothing
  (`approverUsable`, `master/coord/ssh.go:98-120`; 09).

HTTP statuses and JSON for these are in 02. Two rules follow the same test
(`master/auth/keyrule.go:112-140`, `master/auth/keys.go:186-213`): the keys a new registration
is told to exclude are every key the user ever registered, except that for a superadmin or
admin, on a server that can recognise a hardware key, keys on file that are not hardware keys
are left off the list, so a security key registered before attestation was checked can
register again and be recorded as what it is; and "the user's last usable key can't be removed"
counts only keys that would sign the user in now, so under `enforce` a superadmin's passkey can
always be removed and is no reason to let the last hardware key go.

A user's hardware key is recorded as one whatever the role (with roots, every registration asks
for attestation), so it still counts if the user is later made an admin. **Changed from
`2b5e305`:** there the rule was in force exactly while `master serve` had attestation roots, a
key without trusted attestation was refused for every role once roots were given, a model list
refused every other model at registration for every role, and with
roots but no model list no superadmin or admin could register or sign in. None of that holds
since v0.5.15: roots and models only decide what a hardware key *is*; `hardware_keys` decides
whether anyone is held to one.

### 13.2.5 `session`

| Field | Type | Rules |
|---|---|---|
| `id` | string | Hex SHA-256 of the cookie token (the token itself is never stored). |
| `user_id`, `credential_id` | string | The credential must belong to the user. |
| `auth_class` | `classical` \| `pq` | Must equal the credential's class. |
| `issued_at`, `expires_at` | time | `expires_at` > `issued_at`. Lifetime 12 h, cut to the classical-auth cutoff for classical sessions (`master/auth/auth.go:640-645`). |

Sessions are deleted on logout, on key removal, by `user reset-keys` and when their user is
suspended. A maintenance job deletes sessions past `expires_at`, and classical sessions once
the classical-auth cutoff has passed (§13.9); until it runs they are rejected when used.

### 13.2.6 `group`

`id`, `name` (Label, unique), `members` (user ids, no duplicates). v0.6.0 has no command that
creates or edits groups; groups can only exist in a store written by other tooling.

### 13.2.7 `tranche`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `name` | string | Label (relay tranche: exactly `relay`); unique; immutable. A new tranche can't take a node's name (`a node is named "<n>"; a tranche can't take a node's name`, `master/db/db.go:959-966`). |
| `level` | int | 0–1000; 0 = most trusted; immutable. |
| `exposed` | bool | Forced true for gate tranches at creation. |
| `routable` | bool | Never true at level 0. |
| `gate` | bool, omitempty | Gate ⇒ exposed and not routable; immutable. |
| `relay` | bool, omitempty | The built-in relay tranche; immutable. |
| `description` | string, omitempty | |
| `subnet4` | prefix (always serialized; `""` when invalid) | Non-relay: canonical IPv4 prefix inside `mesh_cidr`, not overlapping another tranche's. Relay: must be invalid (empty). Immutable. |
| `subnet6` | prefix, omitzero | Optional canonical IPv6 prefix inside `mesh_cidr`, non-overlapping. Immutable. v0.6.0 never sets it. |
| `created_at` | time | |
| `last_ip4` | addr, omitzero | The address handed out last in this tranche: the allocation cursor of §13.10. Written by the coordinator in the same commit as an enrollment or demotion that allocates an address (so `node.enroll` and `node.demote` audit rows also list a `tranche` change). Absent on older rows and on the relay tranche. Not validated. |

Relay tranche shape (`core/model/model.go:312-323`): name `relay`, `exposed:true`, `routable:false`,
`gate:false`, no subnets; created with level 1000 (`coord.RelayTrancheLevel`) and description
`built-in: relays (docs/relay.md)`. One per mesh (enforced by the unique name).

Obsolete field: rows written before relays existed may carry `may_relay_for`; it is ignored on
load and dropped on the next write (`core/model/model.go:306-308`).

There is no tranche delete or edit command in v0.6.0; only `last_ip4` ever changes.

### 13.2.8 `node`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `owner_user_id` | string | Required. |
| `tranche_id` | string | Required. |
| `name` | string | Label; unique mesh-wide. |
| `mesh_ip4` | addr, omitzero | Non-relay: a host address inside the tranche's `subnet4`, not the network address; unique. Relay: absent. |
| `mesh_ip6` | addr, omitzero | Optional, inside `subnet6`; unique. Never assigned in v0.6.0. |
| `os`, `arch`, `client_version` | string, omitempty | As reported at enrollment (not updated afterwards; live values are kept in memory). |
| `datapath` | `""` \| `kernel` \| `userspace`, omitempty | Relays (which report `relay`) are stored with `""`. |
| `wg_pubkey` | bytes | Exactly 32 bytes; unique; immutable. |
| `mlkem_static_pubkey` | bytes | The node's static keyx public key under sx1 (06 §2.4): exactly **1701** bytes (`model.KEMPublicKeySize = 1568 + 133`, ML-KEM-1024 encapsulation key ‖ P-521 uncompressed point, untagged; `core/model/model.go:539-542,563-564`); immutable. The name is kept from v0.5.14 and earlier. Enrollment checks it with `keyx.ValidPublic` (`bad static KEM public key`, 02). Relays have one too. |
| `node_cert_serial` | string, omitempty | Lowercase hex (`big.Int.Text(16)`) serial of the last issued node certificate. |
| `node_cert_not_after` | time, omitzero | NotAfter of that certificate (written at enrollment and renewal). |
| `prev_cert_serial` | string, omitempty | Serial of the certificate the last renewal was asked with (normally the one `node_cert_serial` replaced). |
| `prev_cert_not_after` | time, omitzero | NotAfter of that certificate. |
| `prev_cert_until` | time, omitzero | Until this instant the previous certificate authenticates the node on every call like the current one; afterwards it is good for renewing only (03 §7). Set at renewal to the previous certificate's NotAfter (zero if that certificate named another owner, tranche or name, was retired or had expired), and cut to now + 1 min when the node is first seen using the new certificate (commit `node.renew.used`). |
| `node_certs` | array of IssuedCert, omitempty | Every unexpired node certificate issued to the node, the current one included (written at enrollment and at each renewal), so that all of them are revoked with the node. A renewal is refused (403) while 12 are on record (`maxNodeCerts`, `master/coord/renew.go:57-66,418-420,460-462`). |
| `service_certs` | array of IssuedCert, omitempty | Unexpired service certificates issued to the node (03 §8), at most 64 after pruning; with the other certificates on record for the node and for its owner's nodes they are bounded in §13.3.7. |
| `revoked_certs` | array of IssuedCert, omitempty | Certificates of this node retired before expiry: every unexpired node certificate on record and its service certificates at the time of a `node transfer`, a `node demote`, a `node rename` or a renewal into another owner, tranche or name (03 §7). |
| `restrict_scope` | string, omitempty | Comma-separated policy targets by id — `self`, `user:<id>`, `group:<id>`, `node:<id>`, `tranche:<id>`; entries are trimmed; anything else (including `*`) is refused. The node may open connections only to nodes one of the targets matches (04). Only the empty string is "no restriction". Set with `node restrict` (§13.6.4). A restricted node can't use an exit node. |
| `exit_users` | array of user ids, omitempty | **New.** Non-empty makes the node an **exit node** for the nodes of these users (`core/model/model.go:399-405`). Each id non-empty and listed once (`exit_users: empty or repeated user id "<id>"`, `core/model/model.go:584-588`); **not** a foreign key and not checked against the user table by the store (a deleted id simply matches nobody; users are never deleted). Set only by `node exit` (§13.6.4), which allows it on a node whose recorded `os` is `linux` or empty and refuses service accounts. How maps carry it (`self.exit`, `exit_clients`, peers with `exit: true`) is in 04; a node B may use exit E (`MayUseExit`, `core/policy/policy.go:175-194`) when E's `exit_users` lists B's owner, B ≠ E, B has no `restrict_scope`, both are active (below), B is in neither a gate nor the relay tranche, E is not in the relay tranche, and B's owner is not a `service` account. |
| `key_expires_at` | time | Required. Enrollment time + 90 days (exposed tranche) or + 180 days (`KeyLifetime`, `master/coord/netmap.go:575-582`). `node reauthorize` moves it (§13.6.4); nothing else does. |
| `last_seen` | time, omitzero | Not written by v0.6.0 (last-seen is kept in memory). |
| `status` | `active` \| `disabled` \| `quarantined` | |
| `created_at` | time | |
| `enroll_credential_id` | string, omitempty | Key that approved enrollment: the key whose assertion approved the request, which need not be the key the session was made with (round 9; `2b5e305` recorded the session's key; `master/coord/enroll.go:668-678`). Immutable once set. Plain id, not a foreign key. |
| `last_credential_id`, `last_credential_at` | string / time, omitempty / omitzero | Latest key approval (enrollment, touch-approved SSH). |
| `held_ip4` | array of `{"ip": <addr>, "until": <time>}`, omitempty | **New (round 9).** Mesh addresses the node gave up when it was moved to another tranche (`node demote`), each with the instant before which no other node is given it: the move + 24 h (`coord.AddrHold` = the map lease, `api.NetMapLeaseValid`; `core/model/model.go:418-464`, `master/coord/coord.go:493-518`). Entries past `until` are dropped at the node's next move; until then they stay in the row and hold nothing. Not validated, not unique, not a foreign key. Absent on older rows. §13.10 has the allocation rule. |
| `held_names` | array of `{"name": <string>, "until": <time>}`, omitempty | **New in v0.5.18** (`core/model/model.go:422-457`, `master/coord/coord.go:498-502`). The names the node gave up in a rename, each with the instant before which no node of **another owner** takes it: the rename + 24 h (`coord.NameHold` = the map lease). At each rename (`Node.HoldName`) entries past `until`, and an entry for the name the node is taking (a held name it takes back is held no longer), are dropped, the name given up is appended, and only the newest 32 are kept (`MaxHeldNames`). Not validated, not unique, not a foreign key. Absent on older rows. The rule that reads it is §13.2.18a. |

`IssuedCert` (`core/model/model.go:466-470`): `{"serial": <lowercase hex, as in
revoked_serials>, "not_after": <time>}`. Entries of `node_certs`, `service_certs` and
`revoked_certs` whose `not_after` has passed are dropped (`PruneCerts`,
`core/model/model.go:477-495`) whenever the coordinator next writes the node for a renewal, a
service certificate, a rename, a transfer or a demotion; until then they stay in the row but are
no longer listed as revoked. `PruneCerts` also clears the three `prev_cert_*` fields once
`prev_cert_not_after` + 30 days (`model.RenewGrace`, `core/model/model.go:472-475`) has passed.

The node's **live certificates** (`LiveCerts`, `core/model/model.go:498-523`) are the
unexpired ones among: `node_cert_serial` (`not_after` from `node_cert_not_after`, else a supplied
fallback: the presented leaf's NotAfter on renewal, now + 7 days elsewhere), `prev_cert_serial`,
every `node_certs` entry and every `service_certs` entry; duplicates by serial removed. Retiring
(`RetireCerts`, `core/model/model.go:525-538`) appends every live certificate not already listed
to `revoked_certs` and empties `service_certs`. No check validates these fields.

These fields feed the revocation list sent in maps, gate configs and relay syncs
(`revokedSerials`, `master/coord/netmap.go:595-629`). A coordinator MUST list: for every node
that is **not active**, all of its live certificates; for every node, its unexpired `revoked_certs`;
and every unexpired row of `retiredcerts` (§13.2.15); sorted, duplicates removed.

Cross-row (`checkNode`, `master/db/db.go:987-1082`):
- A **new name** (insert, or `node rename`) must pass `validate.NodeName`: not one of
  `wpad`, `isatap`, `autodiscover`, `autoconfig`, `local`, `localdomain`, `broadcasthost`,
  `ip6-localhost`, `ip6-loopback`, `ip6-localnet`, `ip6-allnodes`, `ip6-allrouters`
  and not a top-level domain (§13.2.1; `core/validate/validate.go:23-62`), and must not be any
  tranche's name (`node name "<n>" is a tranche's name`; `master/db/db.go:992-1004,1100-1115`), nor
  held from the node's owner (§13.2.18a), nor (**new in v0.5.19**) a name under which the node would
  answer for the **short name of an operator's DNS record** whose only target is not this very node
  (04 §5.1; `checkRecordNotHidden`, `master/db/db.go:1128-1213`; relays have no name in the mesh's
  DNS and are not held to it). In
  the relay tranche the name is held to `validate.RelayNodeName` instead (§13.2.1). Nodes that
  already hold such a name keep it, and none of this is asked when a node keeps its name and moves
  to another tranche; only the record of the node's exact FQDN is (§13.2.16). (`node demote` asks for the short names
  itself since v0.5.22, §13.6.4.)
  Enrollment checks the reserved names at start (by the tranche the request *asks for*: the
  relay rule when that is `relay`, else the node rule; the store checks again against the
  tranche the node is created in) and the rest at approval itself, where every "taken" name gets
  the one generic refusal and the log says which it was (`enrollment refused`, with `user`, `name`,
  `tranche` and `why`; `master/coord/enroll.go:637-653`; 02 §3.4, §5.3). It also refuses a WireGuard
  or static KEM key another node holds; the store holds only `wg_pubkey` unique.
  The store's refusals of a new name are of two kinds, which callers map to their own answers
  (`db.CheckNodeName`, `master/db/db.go:1084-1280`): *invalid* (`ErrNodeNameInvalid`: the Label,
  reserved-name and top-level-domain rules) and *taken* (`ErrNodeNameTaken`: a tranche's name,
  `a dns record named <n>.<tranche>.<mesh_domain> exists; delete it or pick another node name`,
  (v0.5.19) `the dns record <record> exists: a node named "<n>" would answer for its short name;
  delete the record or pick another node name`, `a node named "<n>" already exists`, or the text of
  §13.2.18a; when several apply, the first in this order). The texts name what holds the name and are for
  admins; the node API and the account page give a member one answer for every "taken" (03, 02).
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

**Active** (`core/policy/policy.go:167-173,196-200`): `status == active` AND now < `key_expires_at` AND
the owner exists and is `active`. Only active nodes appear in network maps, get certificates
renewed, and may call the relay and gate APIs (04).

Transitions: `active` ⇄ `quarantined` (`node quarantine` / `node release`), `active` ⇄
`disabled` (`node disable` / `node enable`); any status can be set from any other by these
commands. `node delete` removes the row (blocked while a pinhole, route, DNS record or policy
rule refers to it); its unexpired certificates move to `retiredcerts` and stay on
the revocation list until they expire (§13.2.15), and its WireGuard key is kept in
`tombstone` for 24 h (§13.2.18), together with the mesh addresses it leaves, which no other node
is given during that time (§13.10).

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

Cross-row (`checkPinhole`, `master/db/db.go:1285-1321`): neither end in the relay tranche; source not in a
gate tranche; source tranche level must be **greater** than the destination's (a pinhole is only
for opening "uphill"; downhill is already allowed). Expired pinholes stay in the store and are
ignored by policy evaluation (04). The coordinator sends new maps at the instant
a pinhole expires (§13.9).

### 13.2.10 `route`

| Field | Type | Rules |
|---|---|---|
| `id` | string | |
| `host` | string | Label (under `gate_domain`); unique. |
| `gate_node_id` / `gate_tranche_id` | string, omitempty | Exactly one (`a route needs exactly one gate: a midway node or the gate tranche`, `core/model/model.go:729-731`); must be a node in a gate tranche / a gate tranche. |
| `target_node_id` | string | Its tranche must be routable, level > 0, not gate. |
| `target_port` | uint16 | ≠ 0. |
| `upstream_scheme` | `http` \| `https` | |
| `access` | `public` \| `user` \| `mesh` | `public`: no users or groups; `user`/`mesh`: at least one. |
| `allowed_users`, `allowed_groups` | arrays of ids, omitempty | No duplicate users. |
| `paths` | array of string | Non-empty; each starts with `/`. |
| `methods` | array, omitempty | Checked on active routes: each is one of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, compared case-insensitively (`route add`/`route edit` store them upper-cased). |
| `body_limit` | int64, omitempty | ≥ 0. |
| `rate` | string, omitempty | Checked on active routes: empty (midway's default) or `N/s`, `N/m`, `N/h` with N a plain decimal number > 0 (digits and at most one point; no sign, exponent, `Inf` or `NaN`). |
| `jail` | string, omitempty | Checked on active routes: empty or `N/D`, N a whole number > 0 (digits only), D a Go duration > 0 (e.g. `20/10m`, `5/24h`) and, **from v0.5.22**, at most `876000h` (100 years of 365 days; `jail "<J>": the duration may be 876000h at most`, `core/model/model.go:832-854`). |
| `geo` | string, omitempty | Not validated by the coordinator; passed to midway (11). |
| `deny_anonymizers` | bool, omitempty | |
| `cross_origin` | bool, omitempty | Lets other sites' pages send state-changing requests and WebSocket upgrades to a `user` or `mesh` route (11). |
| `compress` | bool, omitempty | midway gzips compressible responses (11). Refused unless `access` is `public`. |
| `review_at` | time | 0 < `review_at − max(created_at, renewed_at)` ≤ 180 days; must be in the future when an active route's review date or status changes. |
| `created_by` | user id | |
| `created_at`, `renewed_at` (omitzero) | time | |
| `status` | `active` \| `disabled` | |

The `rate`, `jail` and `methods` checks (`Route.CheckRules`, `core/model/model.go:782-854`) are
part of row validation only while `status == active`, so a route stored with
a rule that doesn't parse can still be disabled, and must be corrected (`route edit`) before it
can be enabled or otherwise rewritten.

A route is served only while `status == active`, now < `review_at`, its rules pass `CheckRules`
(a stored route whose rate, jail or methods don't parse is **left out of the gate
configuration**, and `status` and `route list` say so) and the target node is active
(`master/coord/gate.go:153-170`). The gate configuration carries `compress` only for `public`
routes, whatever the row says (`master/coord/gate.go:175-177`). A route counts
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
(`master/coord/enroll.go:703-706`). Becomes `active` automatically when one `relay set` call gives it
both `--priority` and endpoints while it is still in that fresh state (disabled, no endpoints);
endpoints set without `--priority` end the fresh state and leave it disabled
(`master/hostctl/relay.go:233-258`). Later `relay disable` /
`relay enable` toggle it (enable needs endpoints).

RelayUsageRow (id = node id): `node_id`, `report` (the relay's last `RelaySyncRequest`, 08),
`at` (time). No foreign keys. Unwatched (§13.2.2).

### 13.2.12 `reglink`

`id` (hex SHA-256 of the token), `user_id`, `created_at`, `expires_at` (must be after
`created_at`), `used_at` (omitzero). Once written, only `used_at` may be set, once. The token is
32 random bytes, base64url without padding; the link is `<origin>/register/<token>`
(`master/auth/auth.go:212-242`). Lifetime default 1 h, at most 7 days. No link is issued for a
`service` account, and a link whose user is now a `service` account is invalid (§13.2.3). Audit rows
show only `{user_id, expires_at, used}`. Issuing a link marks the user's older unused
links used in the same commit (`voidLinks`, `master/auth/auth.go:243-253`), so at most one link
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
| `not_before`, `not_after` | time, omitzero | X.509 keys. Also on a `relay-ticket` key made by a rotation with an overlap: `not_before` is when the key before it stops being accepted by relays (01 §8.2). Absent on such a key: the one before it is not accepted at all, whatever the clock says (since v0.5.21 a rotation with `--overlap 0` leaves it out; before, it stored the time of the rotation). |
| `created_at` | time | Of the `relay-ticket` keys the newest signs. A rotation gives the new key a `created_at` at least 1 ns after that of every other ticket key (v0.5.21; `master/coord/relay.go:123-131`). |

Keys are insert-only (any update is rejected); old intermediates are kept after rotation. Audit
rows show only `{purpose, tranche_id, not_after}`.

Inventory: one `root` (ECDSA P-256, 10 years), one `coordinator-identity` (an sx1 everyday
signature key, ECDSA P-521 + ML-DSA-87, made by `ca.NewSuiteKey`, `master/ca/ca.go:231-246`), one
`route-assertion`, one or more `relay-ticket` (Ed25519 each; more than one after
`relay rotate-ticket-key`, the newest by `created_at` signing); per non-relay tranche one `ssh-user-ca`
and one `ssh-host-ca` (Ed25519, never rotated) and one or more `intermediate` (ECDSA P-256,
90 days, capped at the root's expiry); the relay tranche has intermediates only. Certificate
profiles are in 01. The authority signs with the first intermediate (newest first) whose
validity covers now (`master/ca/ca.go:451-462`). The coordinator's mesh TLS key (§13.8) is **not** a `key`
row: it is generated in memory and never stored.

### 13.2.14 `policy`, `sshlog`, `hoststate`

- `policy` (one row, id `policy`): `{"id":"policy","policy":{"rules":[{from, to, ports, ssh_as?,
  require_touch?, ssh_forwarding?}]},"node_names"?}` with references in `kind:id` form (`*`, `self`,
  `user:<id>`, `group:<id>`, `node:<id>`, `tranche:<id>`). `ssh_forwarding` (bool, omitempty)
  requires a non-empty `ssh_as` (`policy.Validate`). Default at init: one rule
  `from "*"`, `to "self"`, ports tcp/1-65535 and udp/1-65535 (`core/policy/policy.go:55-61`).
  Semantics in 04 and 09. Every `ssh_as` entry must be a login name
  (`validate.LoginName`, `core/validate/validate.go:96-113`): 1–32 bytes of ASCII letters,
  digits, `.`, `_`, `-`, not starting with `-`; `policy.Validate` refuses anything else
  (`rule <n> ssh_as: …`).
  **`node_names`** (object, omitempty; **new in v0.5.19**; `master/db/db.go:314-337`): for each node a
  rule names, its id → the name it had when the policy was set. `policy set` writes it whole and
  reads it the next time (§13.6.6); nothing else does, and no map depends on it: the policy means the
  nodes, by id. Not validated. Absent on rows written before v0.5.19, on the default policy and on
  one that names no node.
- `sshlog` (journal table, no foreign keys): `id`, `kind` (`user`|`host`), `node_id`,
  `target_id` (omitempty), `principals` (for user certificates the target-bound
  `login@<fqdn>` and nothing else; 09), `key_id`, `touch` (omitempty), `touch_window` (bool,
  omitempty: no touch was asked for this certificate because an earlier touch
  for the same source node, target and login covered it; the commit's actor is that touch's
  approver; 09), `issued`, `expires` (09). When the store can't commit the row the
  certificate is still issued, the whole record is written to the process log at error level
  (`SSH CERTIFICATE ISSUED WITHOUT A STORE RECORD: this line is its record`) and the coordinator
  reports itself unhealthy until restarted (`recordSSH`, `master/coord/ssh.go:447-478`; §13.6.1).
- `hoststate` (id `host`): `classical_auth_sunset` string, the sunset value seen at the last
  start (§13.11).

---

### 13.2.15 `retiredcerts`

The unexpired certificates of deleted nodes, kept so they stay on the revocation list
(`master/db/db.go:151-159`, table at `master/db/db.go:723-726`):

| Field | Type | Rules |
|---|---|---|
| `serial` | string | Row id; lowercase hex, as in `revoked_serials`. |
| `not_after` | time | The certificate's NotAfter; the row stops contributing once `now ≥ not_after`. |
| `node_id`, `node_name` | string | The deleted node (informative). |
| `retired_at` | time | When `node delete` ran. |

Rows are written only by `node delete` (`RetireNodeCerts`, `master/coord/netmap.go:676-702`),
which first deletes every row whose certificate has expired; nothing else prunes the table.
The rows written are the deleted node's live certificates (§13.2.8: superseded
node certificates included) plus its unexpired `revoked_certs`.
`Snapshot` (`master/coord/coord.go:486-491`, `master/coord/maprows.go:70-83`) passes the rows to
`revokedSerials`.

### 13.2.16 `dnsrecord`

Operator-defined DNS names (`core/model/model.go:933-1007`, table and checks at
`master/db/db.go:773-855`): names under the mesh domain and **overrides** of any
other name. An override answers for its name and every name under it, ahead of any resolver.
Delivery to nodes is in 04 §5.1.

| Field | Type | Rules |
|---|---|---|
| `name` | string | Row id. Lowercase, no trailing dot, a valid domain (`validate.Domain`). Never `mesh_domain` itself. Under `mesh_domain`: not `master.<mesh_domain>` (the coordinator's mesh TLS name; `dns name "<n>" is the coordinator's mesh TLS name`, `master/db/db.go:823-825`), not a tranche zone `<t>.<mesh_domain>`, not an existing node's FQDN. Outside it: must not contain `mesh_domain` (be a parent of it), and must not be, or be a parent of, `control_host`, `webauthn_rp_id`, `gate_domain` or (when set) `relay_domain` (`dns name "<n>" would override …`). |
| `nodes` | []string, omitempty | Node ids (foreign keys: a node can't be deleted while a record points at it). Each must have a mesh address (relays can't be targets). Distinct, non-empty. |
| `addrs` | []string, omitempty | IP literals (A for IPv4, AAAA for IPv6); not multicast, zoned or IPv4-mapped; distinct; none inside any `mesh_cidr` prefix (name the node instead). `0.0.0.0` and `::` are allowed (they block the name). |
| `tranches` | []string, omitempty | Tranche ids (foreign keys) limiting which nodes receive the record; empty: all. |
| `comment` | string, omitempty | Why the record exists; ≤ 500 bytes, no control characters. |
| `created_by`, `updated_by` | string | Store actor (`host:<user>` for host commands). |
| `created_at`, `updated_at` | time | |

`nodes` and `addrs` together hold 1–16 targets. Node rows are checked the other way too: a
node can't be inserted, renamed or moved to another tranche if its new FQDN is a record's
name (`master/db/db.go:1005-1009`), and (**new in v0.5.19**) can't be inserted or renamed under a name
with which it would answer for the record's *short* name, unless the record points at that node alone
(§13.2.8; 04 §5.1). A node that is demoted keeps its name, and there `node demote` asks the same (**v0.5.22**; §13.6.4).
The rule holds for the node's name, not for the record: a record can be made
although a node already answers for its short name, the node goes on doing so, and the operator is told
(`db.NodesHidingRecord`, `master/db/db.go:1187-1204`; §13.6.1, §13.6.11).

### 13.2.17 `dnssettings`

One row, id `dns` (`master/db/db.go:68-137`). Without the row the defaults apply: Google
`8.8.8.8:53`, `8.8.4.4:53`, then Cloudflare `1.1.1.1:53`, `1.0.0.1:53`.

| Field | Type | Rules |
|---|---|---|
| `id` | string | Always `dns`. |
| `upstreams` | []string (`ip:port`) | 1–8 resolvers, in order; not unspecified, loopback, multicast, zoned or IPv4-mapped; port non-zero; distinct. Empty only with `off`. |
| `off` | bool | Nodes keep their own resolvers (maps carry no `dns_upstreams`). |
| `comment` | string | ≤ 500 bytes. |
| `updated_by`, `updated_at` | string, time | |

The resolved list (`DNSUpstreams`, `master/db/db.go:98-107`) is the map's `dns_upstreams`
for every node.

### 13.2.18 `tombstone`

What is kept of a deleted node (`master/db/db.go:161-184`, table at
`master/db/db.go:728-738`): for relays its WireGuard key, which relays must go on refusing until
the relay tickets the node was last issued have expired (08); and, since round 9, the mesh
addresses it left, which stay out of use while the row lasts (§13.10).

| Field | Type | Rules |
|---|---|---|
| `node_id` | string | Row id. No foreign key (the node is gone). |
| `node_name` | string | Informative. |
| `wg_pubkey` | bytes | Exactly 32 bytes. |
| `tranche_id` | string, omitempty | The tranche the node was in: only relays serving it get the key in their denylist (08). Absent: every relay gets it. |
| `held_ip4` | array of addr, omitempty | **New (round 9).** The mesh addresses the node left behind: its `mesh_ip4` at deletion, then the unexpired entries of its own `held_ip4` (§13.2.8). None of them is given to another node before `until`. Not validated. Absent on older rows (they hold nothing). |
| `held_names` | array of `{"name", "until"}`, omitempty | **New in v0.5.18.** The names the node left behind: its own name with `until` = deletion + 24 h, and the unexpired entries of its `held_names` (§13.2.8). No node of another owner takes one of them before its `until`. Absent on older rows (they hold nothing). |
| `owner_user_id` | string, omitempty | **New in v0.5.18.** Whose node it was: the owner whose nodes may take the held names at once. Plain id, not a foreign key. Absent on older rows. |
| `deleted_at` | time | When `node delete` ran. |
| `until` | time | After `deleted_at`; `deleted_at` + 24 h (`api.NetMapLeaseValid`). |

Written only by `node delete` (`RetireNode`, `master/coord/netmap.go:634-674`), which first
deletes every tombstone whose `until` has passed; deleted relay-tranche nodes get none (their
WireGuard key registers nowhere, and they have no mesh address). A coordinator MUST keep a
deleted node's key on the relays' denylist for as long as a ticket issued to that node can still
be valid. Note that an address a node gave up by demotion less than 24 h before it was deleted
is held until the *tombstone's* `until` (deletion + 24 h), not its own earlier time.

#### 13.2.18a Held names (v0.5.18; `db.NameHeld`, `master/db/db.go:1215-1255`)

A name `N` is **held from owner `O`** at time `now` when some node row other than the one asking,
or some tombstone, carries a `held_names` entry `{name: N, until}` with `now < until` and belongs
to an owner other than `O` (a tombstone without `owner_user_id` belongs to nobody, and so holds
its names from everyone). The store refuses a node row that **takes** a name held from its owner
— a new node, or a changed name (`checkNode`, `master/db/db.go:998-1000`) — with `the name "<N>"
was another owner's node's until a rename or its deletion, and is kept from other owners until
<RFC 3339 UTC>; pick another name or wait` (the "taken" kind of name error). `master node rename`
prints that text; the node API and the account page answer it like any taken name (03 §12.2,
02 §7.8), and an enrollment approval with the generic refusal (02 §5.3), so that none of them
tells one user another's node names. The same owner's nodes, and the node itself, take the name
at once. A renamed relay's old name is held like any node's (its owner is the relay service
account); a deleted relay leaves no tombstone (§13.2.18) and so holds no name.
A coordinator MUST hold a freed name from other owners for at least as long as a host may go on
answering to it without hearing of the change: upstream's map lease, 24 h (00 §5.2; 09 §3.6).

### 13.2.19 `renewal`

A node's last certificate renewal, kept so that a renewal asked again with the same certificate
gets the same chain back instead of a refusal or a second certificate (03 §7;
`master/db/db.go:186-201`, table at `master/db/db.go:740-758`).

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
`master/db/db.go:202-297`): `{"id":"restore","at":<time of the restore>,"seq":<the backup's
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
bytes`). So is a commit that would take its user past the day's journal budget (§13.3.6).

**Watch sequence (normative in effect).** Besides the commit
sequence `seq`, the store tracks the sequence of the last commit that changed a **watched**
table: any table that is neither a journal table nor unwatched (§13.2.2). Long-polls wake only
on such commits and map versions are built from it (03 §5.5, `Store.Watch`,
`master/store/store.go:651-663,823-842`). A commit that writes only journal rows (plus its
audit row) — `ssh.host-cert`, `ssh.cert` without a touch — or only unwatched rows — a sign-in
(`session.create`), a key rename, a registration link, a relay usage report, `node.renew.used`,
`auth.prune` — changes no map version. A
replacement coordinator SHOULD likewise not wake every node for writes that change no map,
relay configuration or gate configuration.

**Rows in memory (informative; new in v0.5.19; `master/store/row.go:12-191`).** A stored row is kept
with what was read out of it: its decoded value, its unique keys and the rows it refers to, each worked
out once for as long as the row stands. A commit puts a new row in the place of the old one, so nothing
kept can outlive the bytes it came from. Readers that only look share the decoded value
(`store.Rows`, `store.Look`) and must not modify it; a writer gets a copy (`store.Get`). The checks
above are the same, made against the same rows (`checkConstraints`,
`master/store/schema.go:385-445`), and nothing on disk is different: before v0.5.19 the same rows were
decoded again by every commit and every reader.

**Store health (informative; `master/store/health.go`).** A snapshot that fails after a
commit does not fail the commit: the failure is logged, shown by `master status` (§13.6.1) and retried
after 1 min, doubling to at most 1 h; a state too large for one frame stops snapshots and
backups until restart while commits stay durable in the log. An I/O failure in the log or
journal makes the store refuse every later commit until restart. A commit that is in the log when its journal record
can't be written has been made, and since v0.6.0 its caller is told so (it was told of a failure before). **New:** when journal rotation
had to delete a segment younger than 30 days (§13.3.3), the store reports itself not healthy
until restart, with the line `audit journal rotating fast: at <RFC3339> a segment whose newest
record was <age> old was deleted to stay within the size cap; find what is writing so much
(master audit), and copy the journal.* files off the host if you need that history`, and logs a
warning (`master/store/health.go:34-40,53-55,73-76,81-90`). **(v0.6.0)** Two more lines of the same kind: `audit journal damaged:
<n> bytes of <file> can't be read, and backups are made without them; …` after a backup that left records out, and `audit
journal incomplete: at the start its end lacked the rows of commits <a> to <b>, and nothing else holds them; …`
(`master/store/health.go:41-55,67-72`). `/healthz` (02) reports a store that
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
| `action` | string | e.g. `init`, `init.pki`, `tranche.add`, `tranche.relay`, `node.enroll`, `node.renew`, `node.service-cert`, `node.status.quarantined`, `node.transfer`, `node.demote`, `node.rename` (by an admin, by the node or by its owner: one action for all three, §13.6.4), `node.exit` (new), `user.reset_keys` (new), `ca.rotate`, `relay.usage`, `ssh.cert`, `ssh.host-cert`, `session.create`, `credential.register`, `credential.add`, `credential.remove`, `host.env`, `config.set`, `config.hardware_keys` (round 9: the setting recorded at a start, §13.5), `store.accept-loss` (round 9: §13.3.5). |
| `changes` | array | `{table, id, before?, after?}`; `before`/`after` are the row JSON (redacted for `reglink` and `key`), absent for insert/delete. |

Actor conventions: host shell `{"host":"host:<user>@<hostname>"}`; maintenance jobs
`{"host":"master:maintenance"}` (`master/coord/coord.go:422`, `master/auth/maintain.go:65`); node API
`{"user_id":<owner>,"host":"node:<node id>"}`; signed-in user `{"user_id","credential_id","auth_class"}`.
For an act approved with a touch bound to it (adding or removing a key, approving an enrollment,
renaming one's own node on the account page; 02),
the actor is the approving assertion's user and credential, not the session's. The assertion is
checked before the transaction, and another commit may come in between, so the transaction that acts
on it MUST ask again whether it still counts (**v0.5.19**; `Auth.Stands`,
`master/auth/auth.go:671-684`): the user is active and no service account, and the key is theirs,
active, not flagged and one they could sign in with now (§13.2.4). Otherwise nothing is written, and
the answer is that of a failed sign-in (02 §6.11). This holds for a sign-in, adding or removing a key, an
enrollment approval and a rename on the account page. A node that
renames itself (03) commits as the node API does (`{"user_id":<owner>,"host":"node:<node id>"}`).
The `store.accept-loss` row is the one audit row whose `changes` name something that is not a
table: `{"table":"store","id":"lost","after":{…}}` (§13.3.5); a reader of the audit log MUST NOT
assume every `table` is in the schema.

The audit log is a journal table (§13.3.3): it is not in memory or in
snapshots. `master audit` and the account page's sign-in list read it newest first; the
account page looks only at the newest 2000 journal entries (02 §8.2), and `master audit` may
read every journal file on disk. Rotated segments are kept for 30 days, up to 64 of them
(§13.3.3), so the on-disk audit trail is bounded (at most about 64 × 16 MiB plus the current
file); archiving older `journal.*` files is the operator's job.

### 13.3.3 On-disk format (normative (data-compat))

Directory layout: 12 §12.5.3. The process takes an exclusive non-blocking `flock` on `lock`;
a second opener fails (`store: <dir> is in use by another process`).

Frame (`log` records, `snapshot` and journal files; `master/store/wal.go:15-46`):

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
with no rows are left out (`master/store/store.go:893-915`); opening creates
every schema table anyway, so readers MUST treat a missing table as empty. Written
atomically (temporary `.tmp-snapshot-*`, fsync, rename, fsync dir), then the log is replaced by
an empty file. Taken every 1000 commits and when the store is closed (if anything changed).
Before the log is reset, the journal is fsynced.

**Journal files (`master/store/journal.go:22-47`).** Every commit appends one
frame to `<data>/journal` with payload
`{"seq":N,"ops":[{"t":<table>,"id":<id>,"v":<row JSON>},…]}`: the commit's journal ops (its
`sshlog` rows, if any, then its audit row). The journal is **not** fsynced per commit — the same rows are in the fsynced log
record — but before every snapshot, at rotation and on close. When `journal` reaches 16 MiB it is
renamed `journal.NNNNNN` (6 decimal digits, one more than the highest existing number, starting
at `000001`) and a new empty `journal` is started. **Retention (changed after v0.5.12;
`master/store/journal.go:396-444`, defaults `master/store/store.go:52-59,232-237`):** going from the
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
each next `seq` to be exactly previous + 1.

**The end of the log (changed in round 9; `readFrame`, `master/store/wal.go:48-104`,
`master/store/store.go:552-577`).** What follows the last good record is one of:

| What is there | Class | At open |
|---|---|---|
| nothing | clean end | |
| fewer than 16 bytes, or a valid header whose length runs past the end of the file | *torn tail* | discarded (and logged): an append a crash interrupted, never acknowledged |
| only zero bytes, however many | torn tail | discarded: the file was grown and its data never arrived |
| a whole record (valid header, all `n` payload bytes present, ending exactly at the end of the file) that fails its payload CRC and whose **last payload byte is `0x00`** | torn tail | discarded (no written record ends in a zero byte: payloads are JSON) |
| a whole record at the very end that fails its payload CRC and does not end in a zero byte | **damaged last record** | **the store refuses to open** (§13.3.5). Up to `2b5e305` this too was a torn tail and was dropped |
| a bad magic, header CRC or length over 256 MiB that is not all zeros, or a payload CRC failure followed by more data | corruption | the store refuses to open (`store: corrupt data: log damaged at byte <n>`) |

Then the journal is examined, before the log is written to (so a refusal leaves the log as it
was found, a torn tail included): a torn final frame of `journal` is truncated; a whole final
frame that fails its checksum is left in place for the check of §13.3.5; other damage in it is
corruption, unless the log has all that is in the damaged end (since v0.6.0, §13.3.5); damage in a rotated segment is reported as `store: corrupt data` when that segment
is read, except that a rotated segment's whole-but-unreadable last frame is passed over, as
before. The two files are compared (§13.3.5), and then every replayed log record with journal
rows and a `seq` above the journal's last frame is appended to the journal again, so a crash
between the log fsync and the journal write loses nothing.
A table name the schema doesn't know (in the snapshot, or in a log record newer than it) is
corruption, so a coordinator cannot open a store in which a version with additional tables has
written rows to them (§13.5).

### 13.3.4 Backups and restore (normative (data-compat))

`master backup [-dir DIR] [-keep N]` (`master/hostctl/commands.go:868-911`,
`master/store/store.go:961-1009`): pin one moment — a consistent full snapshot (same payload and
frame as `snapshot`, but naming **every** state table, empty ones included, and without touching
the log) and the journal files at their present length: the whole current `journal` file plus
rotated files, newest first, as long as the total stays ≤ 64 MiB, written oldest first — seal
it, and write `<dir>/master-<UTC YYYYMMDDTHHMMSSZ>-seq<N>.ssbk` (mode 0600; dir default
`<data>/backups`, created 0700; the prefix was `hyperspace-` up to v0.5.14). **(v0.6.0)** The file gets its name only when
it is whole and synced: it is written as `.tmp-master-…` first. The command refuses when less than twice the backup's size is
free there (`no room for a backup in <dir>: it takes <n> KiB, and as much again has to stay free for the store, but <m> KiB
are free: …`; `roomFor`, `master/hostctl/commands.go:926-955`), because the store commits to the same disk. Journal records
that can't be read are left out, since a backup with them could not be restored, and `master status` says so (§13.6.1). Writers are held off only
while the moment is pinned, not while it is encoded, and the time in the name is the **snapshot's**
time (the same value the sealed header and the snapshot payload carry).

Output (`master/hostctl/commands.go:897-899`): exactly one line, the new file's path. The
installed backup unit passes the whole output to the upload hook as one argument (12 §12.6.3),
so a replacement MUST print nothing else on success.

Local pruning (`master/hostctl/commands.go:922-990`): after writing, all but the newest
`-keep` (default 30; 0 keeps all) regular files in `<dir>` named `master-*.ssbk`, by name
order, are removed (files named `hyperspace-*.ssbk` are not touched), and since v0.6.0 also what a backup that was
cut short left (`.tmp-master-*`) once it is a day old; what was removed goes to the server's log.

File format (`master/ca/kek.go:126-216`). Written:

| Offset | Size | Content |
|---|---|---|
| 0 | 6 | ASCII `SSBK2\n` |
| 6 | 4 | Header length `h`, uint32 **big-endian**, ≤ 4096 |
| 10 | `h` | Header: JSON `{"format":2,"seq":<snapshot seq>,"time":<snapshot time, UTC>}` (Go `encoding/json` of `BackupHeader`), readable without the KEK |
| 10+`h` | 12 | AES-GCM nonce |
| 22+`h` | rest | AES-256-GCM ciphertext + 16-byte tag of the plaintext: the framed snapshot followed by zero or more journal frames; key = KEK, AAD = ASCII `subspace-backup:2\n` followed by the header bytes exactly as written |

Still read (written up to v0.5.7, so never by a `master` of v0.5.15 or later):

| Offset | Size | Content |
|---|---|---|
| 0 | 6 | ASCII `SSBK1\n` |
| 6 | 12 | AES-GCM nonce |
| 18 | rest | AES-256-GCM ciphertext + tag of the same plaintext; key = KEK, AAD = `subspace-key:backup` |

A reader MUST refuse any other magic, an `SSBK2` header that is longer than 4096 bytes, runs
past the file, is not JSON or whose `format` is not 2, and — after decryption — an `SSBK2`
header whose `seq` or `time` differs from the `seq` and `time` of the snapshot payload inside
(`master/cmd/master/restore.go:121-124`). The header is bound to the content by the AAD: a
file whose header was changed, or moved onto another backup, does not open. The KEK is never in
the backup.

Restore (`master restore <backup-file> [-data DIR] [-newer-than REF [-allow-older]]`,
`master/cmd/master/main.go:570-643`, `master/cmd/master/restore.go`,
`master/store/store.go:1033-1070`):

1. Decrypt; read the snapshot's `seq` and `time`; print `Backup: store seq <N>, snapshot taken
   <RFC 3339> (format <1|2>).`
2. **Age check.** The file name vouches for nothing (whoever can write to the backup
   store can put an older backup under a newer name; restoring it would bring back revoked
   nodes, suspended users and removed keys), so the comparison uses the sealed `seq` and `time`.
   `-newer-than REF` takes `seq:N`; an RFC 3339 time or `YYYY-MM-DD` (UTC); or a backup file
   name or path whose file name matches `^master-(\d{8}T\d{6}Z)-seq(\d+)\.ssbk$`
   (`master/cmd/master/restore.go:33`; a `hyperspace-…` name is not recognized). The backup is *older* when: for
   `seq:N`, its seq < N; for a time or a name, its snapshot time is more than 1 min before the
   reference time; for a name also when its seq is lower than the name's and its time is less
   than 1 s after the name's. (v0.6.0) A backup that is newer by its time but has a lower seq than the name passes with a
   `WARNING: its store sequence is LOWER than the reference's …`: it may come from a copy of the store that still
   runs (`master/cmd/master/restore.go:73-93,126-141`). An older backup is refused unless `-allow-older` is given (then a
   WARNING is printed). `-allow-older` without `-newer-than` is an error. Without a reference
   nothing is refused and a reminder to check is printed.
3. Require an empty or absent target directory. **(v0.6.0)** Make `.restore` in it (0700) and do steps 3 to 5 there; its
   files are moved to the directory itself last, `snapshot` after the others, so a restore that is cut short leaves
   nothing that opens. While `.restore` is there and not empty, `init`, `serve`, `repair`, every host command run without a
   server and another `restore` refuse: `a restore into <dir> was cut short, or is still running; if none is, empty the
   directory, .restore included, and restore again` (`master/cmd/master/restore.go:145-228`). Check the snapshot frame, that the rest is a
   sequence of whole valid frames, `format` 1 and that every table is known; write the snapshot
   as `snapshot` and the journal frames (if any) as `journal`.
4. Open the store and unseal the keys to prove the KEK matches (any failure:
   `restored data does not open: …`; since v0.6.0 what was written is removed again).
5. Commit `restore` (actor `host:<user>@<host>`): the `restore` row (§13.2.20). **(v0.6.0)** The same commit deletes every
   session and every unused registration link, since which of them were ended or used after the backup isn't known. Before
   it, in a commit of its own for each tranche that has addresses, `last_ip4` moves on by min(256, a quarter of the
   subnet) plus a random part of another quarter, so the next nodes don't get what nodes enrolled after the backup held
   (`MarkRestored`, `passNewer`, `master/db/db.go:216-290`). A tranche that breaks a rule newer than the backup stays as it
   was, takes no new node, and is named in a `WARNING: restored as it was, …`.
6. Print what was restored and what the operator has to do: users sign in again; who was still to register needs a new
   link; and what was changed after the backup is gone, including what took access away (nodes deleted or disabled, keys
   removed, pinholes revoked, …) (`master/cmd/master/main.go:634-642`).

Because the root, intermediates and coordinator identity are restored unchanged, nodes and
relays reconnect without re-enrolling; a node that renewed its certificate after the backup was
taken renews again on first contact during the next 7 days (§13.2.20, 03 §7). Audit history
older than what the backup held is only in the archived `journal.*` files.

**Interop note (data-compat):** an old-generation backup decrypts and is written out (steps 1–3) if the KEK
is the one it was sealed with, but step 4 fails: the old `coordinator-identity` key is an Ed25519
seed, not a suite-tagged key (§13.5), so a v0.6.0 master can't restore an old-generation network. A
coordinator of v0.5.14 or earlier fails the same way on a v0.6.0 backup (`ca: bad sealed Ed25519 seed`). A file
whose magic is neither `SSBK2` nor `SSBK1` is refused with `ca: not a master backup`.

### 13.3.5 A store whose newest commits can't be read back; `master repair` (new in round 9)

Source: `master/store/store.go:73-109,260-442,562-569`, `master/store/journal.go:82-152`,
`master/cmd/master/repair.go`; tests `master/store/tail_test.go`,
`master/cmd/master/repair_test.go`. The checks are **normative (data-compat)**; the command
that overrides them is informative.

A commit is acknowledged once its log record is fsynced, and its journal frame is written only
after that (§13.3.3). So at open: a record cut short is a commit nobody was told had happened,
and is dropped; but a *whole* last log record that fails its checksum may be an acknowledged
commit damaged afterwards, and a journal that holds a commit the log does not have proves the
log lost a finished commit. In those cases the store **refuses to open** rather than go on
without them. With `S` the last sequence number replay reached, `P` the snapshot's sequence
number and `J` the `seq` of the journal's last readable frame:

| Found | Outcome |
|---|---|
| The log's last record is whole and fails its payload CRC (§13.3.3 table) | Refused: `…: the log's last record (at byte <off>, <n> bytes, after commit <S>) is whole but fails its checksum; a crash leaves a short record, not this` |
| The journal's last frame is whole and fails its CRC, and `J < S` and `P ≤ J` (the log still holds that commit and every later one) | Not a loss: a warning is logged, the frame is cut off and the records are written again from the log (the journal is not fsynced per commit, so it is the likelier file to come back from a power cut with a bad end) |
| **(v0.6.0)** The journal is damaged further back, with more behind the damage; `J < S` and `P ≤ J` as above, no record that can still be read behind the damage is newer than `S`, and all from the damage on is no longer than what the log would write again | Not a loss: as in the row above. A power cut can leave such a hole in the end that was not synced (`master/store/store.go:334-362`) |
| The journal is damaged further back, otherwise | Refused: `store: corrupt data: journal: damaged at byte <n>`. `master repair` doesn't take it; `docs/operations.md` says what an operator can do |
| **(v0.6.0)** The journal is whole and ends before the snapshot (`J < P`) | Opens. The rows of commits `J+1` to `P` are gone; logged as an error and shown by `master status` (§13.6.1). A snapshot is only taken once the journal is synced, so no crash leaves this |
| The journal's last frame is whole and fails its CRC, otherwise | Refused: `…: the journal's last record (after commit <J>, <b> bytes) is whole but fails its checksum, and the log no longer holds it` |
| `J > S` | Refused: `…: the journal holds commit <J> but the log ends at <S> (<what>): <J−S> finished commit(s) are gone from the log`, `<what>` being `the log ends there cleanly` or `the log ends in <t> bytes of an unfinished record` |

`…` is `store: corrupt data: the newest commits are damaged or missing` (`store.ErrLostCommits`,
which is also an `ErrCorrupt`). A refusal changes neither the log nor a whole journal frame.
The store can't tell a log that was cut short or zeroed on purpose from a crash; the comparison
with the journal catches that only while the journal still has the commit.

`master serve` and every host command run without a server end with `master: <error>` and
exit status 1, followed on standard error by a hint naming the two ways on
(`master/cmd/master/main.go:94-100`, `master/cmd/master/repair.go:16-27`): restore the newest
backup into an empty directory (`master restore`, §13.3.4), or keep the store and give up what
it can't read.

**`master repair [-data DIR] [-accept-lost-commits]`** (`-data` default `/var/lib/master`; any
positional argument: `usage: master repair [-data DIR] [-accept-lost-commits]`). It is a
server-side command like `init` and `restore`, not a host command: it opens the store directory
itself (so the server must be stopped: `store: <dir> is in use by another process`), needs
neither the KEK nor `.env`, and run as root continues as the owner of the store directory as a
host command does (§13.6).

- Without the flag it opens the store as any start would and reports: a refusal as above; or
  `An unfinished last log record (<n> bytes; a commit that never completed) was discarded, as at
  any start.` when there was a torn tail, and `The store opens (last commit <seq>); there is
  nothing to repair.`
- With `-accept-lost-commits` the open goes on where it would refuse
  (`store.Options.AcceptLoss`; a server never sets it):
  1. the damaged whole record at the end of the log, and of the journal, is cut off;
  2. the sequence number moves past everything lost: with `to = max(S, J)`, and at least `S + 1`
     when a log record was discarded (its own number can't be read), the numbers
     `S+1 … to` are **never used for another commit**;
  3. one audit row is appended, **to the journal only** (it is in no log record), at sequence
     `M = to + 1`: `{"seq":M,"time":<now>,"actor":{"host":"host:<user>@<hostname>"},
     "action":"store.accept-loss","changes":[{"table":"store","id":"lost","after":<loss>}]}`
     with `<loss>` = `{"log_bytes":<n>,"journal_bytes":<n>,"journal_seq":<J>,"from":<S+1>,"to":<to>}`,
     each member omitted when zero (`log_bytes`, `journal_bytes`: sizes of the discarded records;
     `journal_seq`: the newest commit the journal holds that the log lost; `from`/`to`: the numbers
     given up, absent when only a journal frame was lost);
  4. the store sequence and watch sequence become `M` and a snapshot is taken, so the log starts
     again after the numbers given up. Until that snapshot is in place the next open refuses
     again (the journal is ahead by the row of step 3) and the repair is simply repeated.

  It prints, as they apply: `Discarded the log's last record (<n> bytes), which failed its
  checksum.`; `Discarded the journal's last record (<n> bytes), which failed its checksum.`;
  `The journal holds commits up to <J> that the log has lost: their audit rows remain, their
  changes are gone.`; `Given up: commit(s) <from> to <to>. Those numbers are not used again.`;
  and ``Recorded as audit row <M> (store.accept-loss). See `master audit` for what the lost
  commits were, redo what still applies, and start the server.``

After a repair the journal's `seq` values may skip the numbers given up (or hold audit rows for
commits whose changes are not in the tables); a reader of the journal MUST NOT require them to
be consecutive. A coordinator that opens an existing store MUST classify the end of the log and
the journal as above and MUST NOT continue silently past a damaged last record; how it lets an
operator override is its own affair, but an override MUST NOT give the sequence number of a
lost commit to a later one (map versions are built from the sequence, §13.9) and SHOULD leave
an audit record of what was given up.

### 13.3.6 Journal budget per user (new in round 9)

Source: `master/store/budget.go`, `master/store/store.go:64-72,802-816`,
`master/db/budget.go:11-51`, `master/cmd/master/main.go:246`; tests
`master/store/budget_test.go`, `master/db/budget_test.go`. **Normative in effect** (the audit
trail is normative, §13.3.2, and its retention is bounded, §13.3.3); the numbers are informative.

Every commit adds an audit row holding the before and after of each row it changed, so whoever
may commit at all may write a lot, and enough journal bytes push recent history out of the
retention of §13.3.3. Commits made in a user's name from a browser session therefore have a
daily budget of journal bytes.

- **Which commits count** (`db.JournalBudget`): those whose actor has a `user_id` and no `host`.
  Not counted: host commands and maintenance (their actor is a `host` alone), what nodes do
  under their own certificates (their actor carries `"host":"node:<id>"` beside the owner's
  `user_id`) but for the two actions of the third budget below, any action starting `ssh.` (the record of an SSH
  certificate, also when a user's touch approved it: the certificate is issued either way), and
  `credential.flag`.
- **Three budgets per user** (two before v0.5.22). Actions starting `auth.` (a use of the user's key: `auth.login`
  and each bound assertion, `auth.key-add`, `auth.key-remove`, `auth.enroll-approve`,
  `auth.node-rename`, `auth.ssh-approve`) or `session.` (`session.create`, `session.logout`), and
  `credential.remove`, count under the key `<user_id> key`; every other counted action under
  `<user_id>`. A session someone else got hold of can thus use up the user's other changes for
  the day but not the user's way back in or out. **(new in v0.5.22)** `node.service-cert` and `node.rename` by an actor
  whose `host` begins with `node:` count under `<user_id> nodes`, for all of the user's nodes together: each
  of them writes the node's row twice, with every certificate on record for it. What nodes do thus takes
  nothing from the user's browser session, nor the other way round. Renewals, reports and everything else
  nodes do count nowhere, as before.
- **Size.** Each budget is a bucket that starts full and fills continuously in 24 h. Its size is `B` bytes for
  the first two and **four shares** of `B` for the nodes' (`nodeShares`, `master/db/budget.go:53-61`;
  8,947,848 bytes, about 8.5 MiB a day), with `B = 64 files × 16 MiB ÷ 30 days ÷ 16` = 2,236,962 bytes (about
  2.13 MiB; a sixteenth of what the journal can take per day while still keeping 30 days;
  `Options.JournalBudgetBytes` overrides it, nothing sets it).
- **Cost of a commit**: `32 + Σ (len(table) + len(id) + len(row JSON) + 24)` over its
  journal-table rows (its audit row, and `sshlog` rows if any).
- **Refusal.** A commit whose cost exceeds what is left **and** whose budget is not full is
  refused before anything is written, with `store: this account has changed too much today; its
  changes are refused until tomorrow` (`store.ErrBudget`); a commit bigger than a whole day's
  budget passes when the budget is full, so no change is impossible for good. Otherwise the cost
  is taken (never below zero). The web API answers such a refusal with 429 and its own text
  (02), the node API with 429, `Retry-After: 900` and `the nodes of this node's owner have made too many changes
  today; try again later` (`master/coord/nodeapi.go:586-592,649-651`, `master/coord/rename.go:192-194`; 03 §8, §12.2).
  Nothing was issued or renamed then. The first refusal of a key is logged as a warning (`store: journal budget used up;
  refusing this key's commits until it fills again`), and again only after the budget has been
  more than half full.
- **State.** In memory only: every budget starts full at a restart. When 16,384 keys are
  held, those whose budget has filled again are dropped.

**What the budget does not count is bounded otherwise (v0.5.18).** The record of an SSH
certificate (an audit row and an `sshlog` row, about 1 KiB) is outside every budget so that no
certificate goes unrecorded; with only the per-node limit of 30 and one per 2 s (03 §3.1), an
owner with many nodes could push everything else out of the journal's retention within hours.
The certificates issued to all of one owner's nodes together are therefore limited to 1000 at
once and one more every 2 s (`limitSSHCertOwner`, `master/coord/limits.go:69-76`; 09 §4.1):
sustained, about 43 000 certificates and some 45 MiB of journal a day per owner. **(v0.5.22)** SSH **host**
certificates are recorded the same way and limited the same way: beside the 10 at once and then one every 10
minutes of a node, those issued to all of one owner's nodes together are 1000 at once and then one a minute,
about 1.5 MiB of journal a day (`limitHostCertOwner`, `master/coord/limits.go:59-66`,
`master/coord/ssh.go:529-531`; 09). Both owner limits are asked last, when the certificate would be issued, so
a request refused for another reason takes nothing from them; over them the answer is 429 with `Retry-After`.

The budget is set for stores opened by `master serve` and by host commands; `init`, `restore`
and `repair` open the store without one. A replacement coordinator MUST bound how much one
signed-in user, and what one user's nodes ask for, can add to the audit trail per unit of time by some means,
and MUST NOT let that bound stop host commands, node renewals or the recording of SSH certificates.

### 13.3.7 How many certificates are on record (new in v0.5.22)

Source: `master/coord/certroom.go:16-130`, `master/coord/nodeapi.go:582-657`,
`master/coord/renew.go:57-66,418-420,460-462`; tests `master/coord/certroom_test.go`,
`master/coord/certroom_internal_test.go`. **Normative in effect**; the numbers are upstream's.

Every map, gate configuration and relay configuration lists the revoked certificates that have not expired
(§13.2.8), and every certificate may be revoked at any time. So the coordinator bounds how many unexpired
certificates are on record:

| Bound | Number | What is refused past it |
|---|---|---|
| Unexpired service certificates of a node, the revoked ones not counted (`maxServiceCerts`; as before) | 64 | a further service certificate: **403** `the node already holds <n> unexpired service certificates` |
| Unexpired certificates on record for a node, node and service certificates, **the revoked ones counted** (`maxCertsPerNode`) | **256** | a further service certificate: **429** |
| The same for all nodes of one owner together (`maxCertsPerOwner`) | **2048** | a further service certificate: **429** |
| Unexpired node certificates of a node, those a rename, a transfer or a demotion revoked counted (`maxNodeCerts`; as before) | 12 | a renewal: **403** `the node already holds <n> unexpired node certificates` (03 §7) |

- **What counts.** For a node: its live certificates (§13.2.8) and the unexpired entries of its
  `revoked_certs`, each serial once. For an owner: the sum over the nodes the user owns now, active or not.
  The certificates of deleted nodes (`retiredcerts`, §13.2.15) count for nobody. SSH certificates are in no
  such list and don't count.
- **When.** In the commit that would issue the service certificate, the first three in the order of the table
  and before anything is signed. The numbers are read off the store, so a restart gives nobody more.
- **The answer** is 429 with `Retry-After` until the first of the certificates counted expires, and a text
  that says which bound it is and that time (`this node has <n> unexpired certificates on record, revoked ones
  included, and gets no more until some expire; the first of them expires at <RFC 3339, UTC>`, or `the nodes
  of this node's owner together have <n> …`; 03 §8). The log has it once an hour for each node (§13.9.2).
- **What is never refused for the two new bounds:** a renewal, and whatever revokes certificates (a rename by
  an admin, a transfer, a demotion, a deletion, a node made inactive). An owner's rename is refused while the
  certificates it would revoke could not be issued again (§13.6.4).
- **What it comes to.** With 100 nodes (§13.2.3) one owner can add about 3,150 serials to the list at the
  most, some 110 kB of JSON: the 2048, and the node certificates issued after they are reached.

A coordinator built elsewhere MUST keep a relay's configuration within the 4 MiB a relay reads (08 §4.7), and SHOULD
do it by bounds like these; nodes get the list too, with every map. It MUST NOT, for such a bound, leave a
revoked certificate out of the list, refuse to revoke one, or refuse a renewal.

---

## 13.4 `master init` (normative in outcome)

Source: `master/cmd/master/main.go:118-230`, `master/db/init.go`,
`master/coord/coord.go:284-311`, `master/coord/relay.go:54-98`.

Flags (`master/cmd/master/main.go:119-137`): `-data` (default `/var/lib/master`), `-env` (default
`/etc/master/.env`), `-control-host`, `-rp-id`, `-mesh-domain`, `-mesh-cidr`, `-gate-domain`,
`-admin`, `-link-ttl` (default 24 h), `-chown`, and **(new, round 9)** `-hardware-keys`
(`enforce` or `warn`, default `enforce`; anything else: `init: -hardware-keys: want enforce or
warn`). **Changed in round 9:** `-control-host`, `-mesh-domain` and `-gate-domain` have **no
defaults** any more (at `2b5e305` they defaulted to the upstream operator's own domains), so five
flags are required: without any of them the command fails with `init: -control-host,
-mesh-domain, -gate-domain, -mesh-cidr and -admin are required`. Steps, in order:

1. Build the deployment (`-rp-id` defaults to `-control-host`) and run `Deployment.Check`.
2. Load `.env` (§13.11). If the KEK file does not exist, create its directory (0700) and a new
   KEK file (§13.7). Load the KEK.
3. Open (create) the store.
4. Commit `init` (actor `host:<user>@<host>`): fail with `db: already initialized` if a config
   row exists; insert the config row, **with `hardware_keys` set to `-hardware-keys`** (`db.Init`
   refuses any value but the two; `master/db/init.go:18-45`); insert the first user
   (`status:"active"`, `roles:["superadmin"]`, no enroll tranches).
5. Commit `init.pki` (`InitPKI`, `master/coord/coord.go:284-311`): create and insert the root CA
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

**A new network starts with the hardware-key rule enforced** unless `-hardware-keys warn` is
given. The first superadmin's registration link then works only once `master serve` runs with
attestation roots and at least one approved model (§13.8): until then beginning the registration
is refused (`this account needs a hardware security key of an approved model, and this server
has no approved models yet; ask its operator`, §13.2.4), and the key registered must be a
hardware key. `init` says so after the tranche hint (`master/cmd/master/main.go:223-227`): under
`enforce`, a paragraph beginning `Hardware keys are enforced (hardware_keys = enforce): …` that
names the two files `master install` creates (§13.6.12); under `warn`, one beginning `WARNING:
hardware keys are NOT enforced (hardware_keys = warn): …` with the command that turns the rule
on (`master config set hardware_keys enforce`, §13.6.10).

**Informative: how the live next network was initialized** (`deploy/next/install-master.sh:204-224`).
On a host whose store is empty, and only when asked for a new network by name
(`scripts/deploy-next.sh install-master --new-network`; round 9: without it an empty store
directory stops the script, and it never initializes over an existing store,
`deploy/next/install-master.sh:105-124`), the install script runs, before the server first starts
(host commands open the store themselves while no server runs):

```sh
master init -chown master -data /var/lib/master -env /etc/master/.env \
    -control-host CONTROL_HOST -mesh-domain MESH_DOMAIN -gate-domain GATE_DOMAIN \
    -mesh-cidr MESH_CIDR -admin ADMIN -hardware-keys HARDWARE_KEYS
master tranche add core  -level 0
master tranche add cloud -level 1 -routable
master tranche add edge  -level 2 -exposed -routable
master tranche add gate  -level 3 -gate
master user tranches ADMIN +core +cloud +edge
```

so the superadmin may enroll into every tranche but `gate`. `HARDWARE_KEYS` is `enforce` unless
the deployment's settings say `warn`. What `init` prints goes to a file only root reads and is
shown with the registration link left out (the script's output is kept by the session manager);
the link is issued again over a session whose output is not kept (`scripts/deploy-next.sh link`).
The server then runs as `master serve
-data /var/lib/master -env /etc/master/.env -attestation-roots /etc/master/attestation-roots.pem
-allowed-aaguids-file /etc/master/allowed-aaguids -withhold-from-old-clients` (a systemd drop-in,
`deploy/next/install-master.sh:193-202`; the two files are checked with `master key-policy`
before they are put in place and the server restarted, §13.6.12); `relay_domain` is set
afterwards with `master config set
relay_domain`. To enroll the gate, `scripts/deploy-next.sh install-midway` gives the admin `+gate`,
creates a service account (`master user add svc-midway -role service`, name configurable) with
`+gate`, and after the admin approves midway's enrollment hands the node to it with `master node
transfer` (`scripts/deploy-next.sh:490-508`).

## 13.5 Startup and migrations

**There is no migration from an old-generation store (v0.5.14 and earlier).** `master` opens a store directory with the same
code as v0.5.12 (the table set and format are the same), and then unseals every key
(`LoadAuthority`, `master/coord/coord.go:313-320`). An old-generation store's `coordinator-identity` key is a
sealed 32-byte Ed25519 seed; `master` reads it as a suite-tagged private key (`unsealSuite`,
`master/ca/ca.go:248-263`): the seed's first two bytes are taken for a suite id, so opening fails with
`suite: malformed value` (id 0), `suite: unknown suite: <n>` or, for id 1, `suite: malformed value`
from the key parser (and with another KEK, earlier, when unsealing). `serve` and every host command
then exit with that error; `restore` reports `restored data does not open: …`. The default paths
differ too (`/var/lib/master` and `/etc/master/.env`, where v0.5.14 and earlier used `/var/lib/hyperspace` and
`/etc/hyperspace/.env`), so a master installed beside an old coordinator doesn't find its store. Rows
an old-generation store holds would also fail validation on their next write (`roles ["member"]`, 1184-byte
`mlkem_static_pubkey`). A new network starts with `master init` (§13.4). The migrations below are the
ones the code still carries for older stores of the same generation.

On every `master serve` (`master/cmd/master/main.go:278-491`), before serving:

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
   (§13.6); `init` and `restore` don't, nor do `repair` and `key-policy` (§13.6.12).
1. Load `.env`; log a warning if the sunset was defaulted and for each unknown variable.
2. Load the KEK; open the store (log `seq`, snapshot seq, replay count, `migrated_to_journal`
   count, torn tail), including the journal migration below; **(round 9)** a store whose newest
   commits can't all be read back stops startup here with the errors and the hint of §13.3.5;
   refuse with
   `store is not initialized; run master init` if there is no config row; unseal the keys (an
   old-generation store fails here, above). **(v0.5.18, informative)** `master serve` first makes
   its process undumpable on Linux (`prctl(PR_SET_DUMPABLE, 0)`; a failure is the warning `master:
   warning: memory stays open to same-user processes: …`; `master/cmd/master/main.go:76-78`), and
   after the clock check it warns when the stored policy holds something `policy set` would now
   refuse (§13.6.6). **Clock check (informative):** a warning is logged (`the host clock looks wrong: …`) when the clock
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
7. **Key policy (rewritten in round 9; `applyKeyPolicy`, `reportKeyRule`,
   `master/cmd/master/attestation.go:184-243`).** Read `-attestation-roots`, `-allowed-aaguids`
   and `-allowed-aaguids-file` (§13.8). Startup stops on a named file that can't be read, a
   certificate that doesn't parse, a bad AAGUID, or models given without `-attestation-roots`;
   a roots file that holds no certificate, and an empty model list, are accepted and configure
   nothing (at `2b5e305` a roots file without a certificate stopped startup). A roots or models
   file that fails the ownership and mode test of step 0 is reported, not refused (`SECURITY: a
   file that decides which keys count as hardware keys can be changed by others`, error level).
   If the config row has no `hardware_keys`, one is recorded (the migration below). Then the
   state of the rule is logged:
   - not enforced (`warn`): at **error** level, at every start, `SECURITY: the hardware-key rule
     is NOT ENFORCED: superadmins and admins register and sign in with any key that verifies
     them, synced passkeys included`, with `hardware_keys`, `would_be_refused` (the active
     superadmins and admins without a usable hardware key, comma-separated), `attestation_roots`,
     `models` and `to_enforce=master config set hardware_keys enforce`;
   - enforced: `hardware keys are enforced for superadmins and admins` (info); then, as they
     apply, `hardware keys are enforced, but this server can't recognise one: no superadmin or
     admin can register a key until it has attestation roots and approved models` (error; no
     roots or no model), `superadmins and admins without a hardware key can't sign in until they
     register one` (warning, with the accounts), and `NO SUPERADMIN CAN SIGN IN: hardware keys
     are enforced and none of them has one` (error; no active superadmin has a usable hardware
     key while at least one has some usable key).

   The log line `new security keys need trusted attestation` of `2b5e305` is gone. Log the
   classical-auth sunset status; log CRITICAL when any admin (superadmins included: `AtLeast(admin)`) lacks a PQ
   credential and 30 days or fewer remain before the cutoff (`master/auth/sunset.go:113`). In
   v0.6.0 every credential is classical, so this fires from 30 days before the cutoff onward
   (also after it has passed) whenever an active admin or superadmin exists (informative).
8. Start the maintenance jobs (§13.9; `master/cmd/master/main.go:385-388`; the first run rotates due
   intermediates, issues the mesh TLS certificate and prunes sessions and links, and, since v0.5.19,
   makes the release deltas that are missing, §13.6.9). Open the listeners and restore the
   pending pool's node addresses from `<data>/node-addrs.json` (§13.8). Outside `-dev` mode, issue
   the mesh TLS certificate (§13.8) — failure aborts startup with `mesh TLS certificate: …` — and
   then serve.

A key for the made-up credentials shown for unknown usernames at sign-in (02) is
derived at every start as HMAC-SHA-256(key = HMAC-SHA-256(key = KEK, `subspace-kek-derive-v1`),
message = `sign-in decoys`) (`master/ca/kek.go:67-92`, `master/cmd/master/main.go:268-271`);
nothing is stored. (Informative: only its stability across restarts and restores is
observable.)

**`-withhold-from-old-clients`** (default false): see 04 for what it changes in maps.
Without it `serve` logs at start that clients older than v0.5.8 are still told the names and
addresses of the peers they may only answer. The live next network runs with it on
(`deploy/next/install-master.sh:200`). `master status` reports it (§13.6.1).

Tolerances the data model still has: tranche rows carrying the obsolete `may_relay_for` field
load fine and lose it on the next write; credentials without `position` sort by `created_at`;
tranches without `last_ip4` start the round-robin cursor at their highest used address
(§13.10); nodes without `node_cert_not_after` fall back as described in §13.2.8.

**Journal migration (`master/store/store.go:444-501,614-636`; informative, only a pre-v0.3.x store
needs it).** When a store's snapshot still holds `audit` or `sshlog` rows, the first open:

1. writes them, in id order, as journal frames into `journal.000000` (atomically, only if that
   file does not exist yet): audit rows keep their commit `seq`, SSH-log rows get `seq` 0; one
   row per frame;
2. appends journal rows from log records newer than the journal (as on every open);
3. takes a snapshot without the journal tables, so the rows now live only in the journal.

The count is logged as `migrated_to_journal`. A crash between steps 1 and 3 repeats steps 2–3 on
the next open without rewriting `journal.000000`.

**`hardware_keys` migration (new in round 9; normative (data-compat); `db.MigrateHardwareKeys`,
`master/db/init.go:47-72`; `applyKeyPolicy`, `master/cmd/master/attestation.go:184-217`).** A
store written before the setting existed (v0.6.0-next, or upstream up to `2b5e305`) has a config
row without `hardware_keys`. It opens as it is: no row is rewritten at open, credentials keep
the `kind` they have (empty where the old server had no attestation roots). The setting is
recorded by **`master serve`** at its first start, in step 7. No other command records it by
itself: host commands run without a server leave it unrecorded (`master status` and `config
show` say so, §13.6.1, §13.6.10), unless the operator sets it outright with `master config set
hardware_keys` (§13.6.10), which the migration then leaves alone. At that start:

1. Read the key policy flags; let *roots* be "the roots file holds at least one certificate".
2. Let *lockout* be: no active superadmin has a usable hardware key (a credential that is
   `active`, not flagged, with `kind = hardware`), while at least one active superadmin has some
   usable key.
3. Commit `config.hardware_keys` (actor `host:<user>@<hostname>` of the serving process): set
   `hardware_keys` to `enforce` if *roots* and not *lockout*, else to `warn`. Only that field
   changes. A row that already has the setting is left alone (no commit).
4. Log, as a warning, `this store predates the hardware_keys setting: recorded it as the rule
   stood (enforced only where master serve had attestation roots and a superadmin had a hardware
   key)` with `hardware_keys=<mode>` and `attestation_roots=<bool>`; then the report of step 7.

So an upgrade never starts refusing the keys superadmins and admins sign in with: `enforce` is
recorded only where the old rule was in force (the old server had roots) and at least one
superadmin already holds a hardware key, or no superadmin has any usable key at all. The
operator turns the rule on afterwards (`master config set hardware_keys enforce`, §13.6.10).

Upstream keeps a store written by `2b5e305` as a test fixture
(`master/cmd/master/testdata/store-before-hardware-keys/`: the files `snapshot` (5300 bytes),
`journal` (14606 bytes), an empty `log` and `lock`; `testdata/README.md`,
`testdata/storegen/main.go`): a network with `control_host` and RP ID `control.example.test`,
`mesh_domain` `mesh.example.test`, `gate_domain` `gate.example.test`, `mesh_cidr`
`10.96.0.0/12`, a superadmin `admin` with two keys (`admin-1`, `admin-2`), an admin `ops`
(`ops-1`) and a user `bob` (`bob-1`); every key was registered through a link and has signed in
once, and every credential has an empty `kind`. `master/cmd/master/upgrade_test.go` fixes what
a v0.6.0 start makes of it, and a replacement that opens such a store MUST match:

| Started with | Recorded | Afterwards |
|---|---|---|
| the two files as `master install` leaves them (comments only: no root, no model) | `warn` | The start logs `NOT ENFORCED` at error level and names `admin` and `ops`. All four keys still sign their owners in, with the roles they had. `admin`, `ops` and `bob` can each still register a new key without attestation. A second start changes nothing. |
| a roots file with one vendor root and a models file with one model, filled in before the first start | `warn` (every superadmin's keys are unattested, so *lockout* holds) | All four keys still sign in. `admin` and `ops` each register an attested key of the approved model: its `kind` is `hardware`. After `hardware_keys` is set to `enforce`, a start logs neither `NOT ENFORCED` nor anything at error level; `bob-1` still signs `bob` in; `admin-1`, `admin-2` and `ops-1` are refused with the hardware-key text of §13.2.4; the new hardware keys sign in. |

**Downgrade:** there is none to v0.5.14 or earlier (above). Store and backup formats are those of v0.5.12, so
the old generation's notes on table sets and older stores no longer apply to any store a v0.6.0 master
can open.

Between v0.6.0, v0.5.22, v0.5.21, v0.5.20 and v0.5.19 nothing differs. Going back from any of them to a `master` of
v0.5.15 to v0.5.18 works: the formats and the table set are the
same, and an optional field the older binary doesn't know is ignored on load and lost when it writes
that row again (§13.2: rows are re-encoded from the fields the writer knows). Those fields are:

| Field | Unknown to a `master` before | What is lost with it |
|---|---|---|
| `policy.node_names` (§13.2.14) | v0.5.19 | The row is written by `policy set` only, which then checks no names. The next `policy set` of v0.5.19 goes by the names nodes are known to have given up (§13.6.6). |
| `node.held_names`, `tombstone.held_names`, `tombstone.owner_user_id` (§13.2.18a) | v0.5.18 | Freed names are held from nobody. |

An older `master` also keeps three releases, not four, when it publishes one (§13.6.9), and neither
makes nor serves deltas: their files are left where they are and go with their release's directory.

Going back to the `master` of v0.6.0-next or of `2b5e305` works at the format
level too (it opens the store and restores the backup), with these further differences, which a
replacement that shares a store directory with upstream binaries of both ages has to expect:

- The older binary has no `-allowed-aaguids-file` flag and refuses an `-attestation-roots` file
  without a certificate, so it does not start with the command line of the v0.6.0 unit
  (§13.6.12).
- It also ignores `config.hardware_keys`, `node.held_ip4` and `tombstone.held_ip4`, and loses them in
  a row it writes again.
  For the config row that happens on `master config set`; v0.6.0 then finds no setting at its
  next start and records one afresh by the rule above.
- While it runs, the hardware-key rule is its own (in force exactly while it has attestation
  roots, §13.2.4), no address is held (§13.10), a whole last log record that fails its checksum
  is dropped as a torn tail (§13.3.3), there is no journal budget (§13.3.6), and `master init`
  has built-in domain defaults (§13.4).
- It reads a journal that `master repair` wrote (§13.3.5) like any other: audit rows are not
  interpreted. This was not tested upstream.

---

## 13.6 Admin command surface (host commands)

All administration in v0.6.0 is through host commands (`master <command>`) run on the
coordinator host (12 §12.3.6); the web UI has no admin pages (02). Host-shell access is the trust root
(spec §3d), so host commands need no key touch and no role: whoever runs them may, for example, add a
superadmin. Records that need a user as creator (pinholes, routes) are attributed to the **first user in
id order whose role is admin or superadmin** (`hostUserID`, `master/hostctl/commands.go:1067-1076`); the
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

**Without a server (`master/cmd/master/main.go:528-542`,
`master/cmd/master/privs.go:12-73`).** A host command run as root when no server is running
first switches the whole process (no supplementary groups) to the owner of the store directory
when that is not root, and refuses if it can't (`the server is not running; running as root in
<dir>, which uid <n> owns, is refused, …`); it then makes the host file check of §13.5 step 0
before opening the store, and runs the command marked *offline* (`hostctl.ExecuteOffline`,
`master/hostctl/hostctl.go:92-97`), which only `status` looks at (§13.6.1). The live next network's
install script uses this to make tranches before the server first starts (§13.4).

**`fingerprint` (new in v0.5.18; `master/hostctl/commands.go:77-87`).** No arguments, no commit:
prints the coordinator fingerprint (01 §8.6) and a newline. It answers from the running
server's keys and is refused offline (`fingerprint: needs the running server`). It exists so
that a host can be enrolled with `--fingerprint` from the master host's word (12 §12.3.6).

### 13.6.1 `status`

Prints (`master/hostctl/commands.go:1126-1211`): one `UNHEALTHY: <problem> (<n>
times since <RFC3339>)` line per problem the running coordinator has raised (e.g. SSH
certificates issued without a store record, §13.2.14; a problem stays until restart);
`store seq N`; `  STORE <condition>` when the store is not healthy (§13.3.1, including the
journal-rotation warning and, since v0.6.0, the lines on damaged and missing journal rows);
the classical-auth sunset (`last day <date> UTC (cutoff <RFC3339>)`, `
[default]` if defaulted, then `PASSED: …` or `<n> days left`); users without a PQ credential and
whether every admin has one; a CRITICAL line when admins would be locked out; **(round 9)** where
the hardware-key rule stands (below); the soonest
intermediate expiry; **(new)** the state of `-withhold-from-old-clients`
(`master/hostctl/commands.go:1159-1176`): with no server running, `-withhold-from-old-clients:
unknown, no server is running (it is a flag of master serve); ` followed by `<n> nodes report a
client older than v0.5.8: <names>` or `no node reports a client older than v0.5.8`; with a server
running without the flag, `-withhold-from-old-clients is off; <n> nodes report a client older than
v0.5.8: <names>` or `-withhold-from-old-clients is off, and no node reports a client older than
v0.5.8: turn it on (docs/operations.md, Compatibility switches)`; nothing when it is on. Then each
active route whose review is due within 30 days;
`route <host> is NOT SERVED: <error> (correct it with: master route edit <host> ...)` for
each active route whose rules don't parse (§13.2.10); **(new in v0.5.19)** for each DNS record and each
node that answers for its short name before it does (04 §5.1), `dns record <record>: node <n>
(<owner>'s, in <tranche>) answers for this record's short name on the nodes that reach it: rename the
node, or use the full name <record>` (`master/hostctl/commands.go:1187-1191`,
`master/hostctl/dns.go:213-215`); and for each node with status `active`
(relays included) whose keys expire within 30 days `node <name> (<tranche>): keys expire
<date>, <note>: master node reauthorize <name>` — `<note>` is `<n> days left` (≤ 30 days),
`<n> days left!` (≤ 7 days), `<n> hours left!!` (≤ 24 h) — or `node <name> (<tranche>): keys
EXPIRED on <date>; it is out of the mesh until: master node reauthorize <name>`; and
`<u> users, <t> tranches, <n> nodes`.

**Hardware-key lines (round 9; `keyRuleStatus`, `master/hostctl/keyrule.go:19-50`,
`master/auth/keyrule.go:141-223`).** `<given>` is `attestation roots: yes|no, approved models:
<n>`, or with no server running `attestation roots and approved models: unknown, no server is
running (they are flags of master serve)`. The accounts named are the **active** superadmins and
admins with no usable hardware key (active, not flagged, `kind = hardware`), sorted by name and
joined with `, `; `nobody` when there are none.

- `hardware_keys = enforce`: `hardware keys for superadmins and admins: enforced (<given>)`;
  then, as they apply, `  NO KEY CAN REGISTER AS A HARDWARE KEY: the server needs attestation
  roots and approved models (docs/operations.md, Hardware keys)` (a server is running and has no
  roots or no model); `  without a hardware key, can't sign in: <names> (master recover NAME)`;
  `  CRITICAL: no superadmin has a hardware key; none can sign in` (no active superadmin has a
  usable hardware key while at least one has some usable key).
- otherwise: `hardware keys for superadmins and admins: NOT ENFORCED (hardware_keys: <mode>);
  any key that verifies them signs them in (<given>)`, `<mode>` being `warn` or `not recorded
  yet; master serve records it at its next start`; then `  would be refused once enforced:
  <names>` and `  to enforce: master config set hardware_keys enforce (docs/operations.md,
  Hardware keys)`.

### 13.6.2 Users

- `user add <username> [-role superadmin|admin|user|service] [-display NAME] [-ttl 1h]`
  (`user.add`, `master/hostctl/commands.go:88-114`): insert the user with `roles` `[<role>]` (default
  `user`; `-admin` is gone; any other value fails row validation, §13.2.3). For a person, then
  issue a registration link (separate commit) and print `Registration link for <u> (valid until
  <RFC3339>, works once):` + the link. For `service`, print `service account <u> added: it never
  signs in; enroll its nodes with a token` and no link (there is no token enrollment at `3724ec6`:
  a service account's nodes are enrolled by a person and handed over with `node transfer`, §13.4).
  No quorum or approval applies (§13.2.3).
- `user register-link <username> [-ttl 1h]` (`user.register-link`): new link; the user must be
  active and not a `service` account. The user's older unused links are voided in the same commit
  (§13.2.12).
- `recover <admin-username> [-ttl 1h]`: same as `register-link` but refuses a user whose role is
  not admin or superadmin (break-glass).
- **(new)** `user reset-keys <username> [-ttl 1h]` (`user.reset_keys`,
  `master/hostctl/commands.go:202-235`): in one commit, set every credential of the user that is not
  `removed` to `removed`, delete the user's sessions and void the user's unused links
  (`auth.EndUserAccess`); then issue a new registration link as `register-link` does (its own
  commit) and print `<u>: <n> key(s) removed, sessions and links ended` and the link. Refused for a
  `service` account (`<u> is a service account: it has no keys`). It doesn't change the role or
  status, and nodes the user enrolled keep their certificates.
- `user list`: table `USER ROLES STATUS KEYS MAY ENROLL INTO`; KEYS is `<active> (pq <n>,
  hardware <n>)` (**changed in round 9**: `(pq <n>)` before; `hardware` counts the active keys
  with `kind = hardware`; `master/hostctl/commands.go:135-162`).
- **(round 9)** Every command that prints a registration link (`user add`, `user register-link`,
  `recover`, `user reset-keys`) adds, for a user whose role is admin or superadmin, one more
  line after a blank one (`registerLink`, `master/hostctl/commands.go:1008-1027`): while
  `hardware_keys` is not `enforce`, `<u> is a superadmin or admin, and hardware keys are NOT
  enforced: any key that verifies them registers (master status).`; under `enforce`, `<u> must
  register a hardware key of an approved model (hardware_keys = enforce).`, or, when a server is
  running that has no attestation roots or no approved model, `WARNING: <u> must register a
  hardware key (hardware_keys = enforce), and this server has no attestation roots or no
  approved models: the link can't be used until it has both (docs/operations.md, Hardware
  keys).`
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
- `node delete <node>` (`node.delete`, `master/hostctl/commands.go:306-331`): also deletes the
  node's `relay`, `relayusage` and `renewal` rows, records its unexpired certificates
  in `retiredcerts` (§13.2.15) and its WireGuard key in `tombstone` (§13.2.18), with the mesh
  addresses it leaves (round 9; §13.10). Other nodes'
  `exit_users` are not touched (they name users, not nodes).
- `node rename <node> <new-name>` (`node.rename`, `master/hostctl/commands.go:332-349`;
  **since v0.5.15** through `coord.RenameNode`, `master/coord/rename.go:56-81`, the one rename
  that the node call and the account page use too). If the
  name actually changes, the new name is first checked as the store would check it at commit
  (`db.CheckNodeName`, §13.2.8: the refusal says whether the name is invalid, a tranche's, a DNS
  record's, one under which the node would answer for a record's short name (new in v0.5.19), another
  node's or held for another owner, e.g. `a node named "<n>" already exists`), then every live
  certificate of the node is retired into
  `revoked_certs` in the same commit (they name the old FQDN, which another node may take at
  once; fallback NotAfter now + 7 days). A rename to the name the node already has writes
  nothing (no commit, no audit row). Either way it prints `<old> is now <new>; it renews its
  certificate automatically`. The new
  name must not be reserved for nodes, a top-level domain (relays excepted) or a tranche's name
  (§13.2.1, §13.2.8). The host command renames any node, relays and midway hosts and inactive
  nodes included, and is not rate limited.
  **Who else may rename (v0.5.15; limits changed in v0.5.22; `master/coord/rename.go:83-154,222-278`).** A node's owner
  may rename it without an admin, in two ways that end in the same commit (`node.rename`): the
  node itself asks (`POST /api/v1/node/rename`, 03 — the owner runs `subspace rename` on it),
  or the owner asks on the account page with a key touch bound to that node and that name
  (purpose `node-rename`, 02). For both the coordinator MUST check, in this order, that the
  node exists and is owned by the caller (else *no such node*); that it is in neither the relay
  tranche nor a gate tranche (`relays and midway hosts are renamed by an admin (master node
  rename)`); that it is active (§13.2.8; `this node is not active (suspended, or its keys have
  expired); ask an admin`); and, unless the name is the one it has (then nothing is written),
  that the name is free: `you already have a node named "<n>"` when another node of the same
  owner holds it, **one** answer, `the name "<n>" is taken; pick another`, when a tranche, a DNS
  record (since v0.5.19 also by its short name) or another user's node does, or another owner's node
  did until less than 24 h ago (separate answers would let any member map every node and
  tranche name), and the `validate.NodeName` text when the name is invalid. No role is asked
  for: a `user` renames their own nodes as a superadmin does theirs.
  **Then there must be room to issue again what the rename revokes (new in v0.5.22;** `roomToRename`,
  `master/coord/certroom.go:100-130`**):** the node's unexpired node certificates and two more are at most 12,
  and, if it has valid service certificates, as many again fit under each of the two bounds of §13.3.7 (256
  for the node, 2048 for the owner's nodes). Else the rename is refused as one too many: `this node was
  renamed too often lately; try again later`, or a text that begins `a rename revokes this node's <n> service
  certificates, and …`. **The limits (v0.5.22;** in memory; `allowRename`, `master/coord/rename.go:115-139`,
  `master/coord/limits.go:112-125`**).** Renames by these two ways share them: **2 at once and then one every
  24 h per node** (`limitRenamed`; it was one every 2 h), and **120 at once and then one every 2 h for all
  nodes of one owner together** (`limitRenamedOwner`: 20 more than the nodes one may own). The checks above
  come first, so a rename that is refused for another reason, or to the name the node has, takes nothing; then
  the node's limit is asked, then the owner's (`the nodes of this owner were renamed too often lately; try
  again later`), and a node that is over its own takes nothing from its owner's. The checks are made again in
  the commit, which also counts against a journal budget (§13.3.6). Beside them, the **calls** a node makes to
  rename itself are 2 at once and then one every 2 h, whatever the answer (`limitRename`). These are kept
  below the renewal limit (3, then one an hour), because every rename makes the node renew. An admin's rename
  is held to none of this. **(new in v0.5.19)** On the account page
  a user may also ask for only so many names, whatever the answers: **20 at once and then one every
  5 min per user**, counted when the rename is begun, before any touch, free names included
  (`limitNameAsk`, `master/coord/limits.go:126-129`, `master/coord/rename.go:225-246`): the answer says
  that a name exists, whoever has it. Past it: `you tried too many names in a short time; try again in a
  few minutes` (429). The rename itself is checked again in its commit, the approval too (§13.3.2).
  Statuses and bodies are in 03
  and 02.
- `node reauthorize <node> [-days N]` (`node.reauthorize`,
  `master/hostctl/commands.go:1213-1253`): set `key_expires_at` to now + N days. N defaults to,
  and may not exceed, the tranche's key lifetime (90 days exposed, else 180); `-days` outside
  1..that is refused, however large the number (0 is the same as leaving it out) (`-days must be 1 to <N> for a node in tranche <t>`).
  Prints `<node>: keys now expire <date> (was <date>)`, a note when the node
  is not `active`, and a note about its certificate: expired but within 30 days (it renews by
  itself on next contact) or expired more than 30 days ago (it can't renew any more; delete and
  enroll again).
- `node restrict <node> [<target>,...|none]` (`node.restrict`,
  `master/hostctl/commands.go:355-389`, `master/coord/policynames.go:276-307`): with one
  argument, shows the node's restriction; with targets (`self`, `user:NAME`, `group:NAME`,
  `node:NAME`, `tranche:NAME`, comma-separated; names resolved to ids), sets `restrict_scope`
  (§13.2.8); `none` clears it. `*` is refused. A restricted node can't use an exit node.
- **(new)** `node exit <node> [<user>,...|off]` (`node.exit`, `master/hostctl/commands.go:390-442`):
  with one argument, prints `<node> is an exit node for the nodes of: <u1>, <u2> (they turn it on
  with subspace exit <node>)` or `<node> is not an exit node` (a stored id with no user is left
  out). With `off`, clears `exit_users`. Otherwise `exit_users` is **replaced** by the users named
  (comma-separated usernames, resolved to ids, duplicates dropped, in the order given), and the
  same line is printed; refused when the node's recorded `os` is set and is not `linux` (`<node>
  runs <os>: only a Linux node can be an exit node`), for an unknown user, and for a `service`
  account (`<u> is a service account: its nodes don't browse the internet`). The node's tranche,
  status and owner are not checked here (an inactive exit serves nobody, §13.2.8). What it changes
  in maps is in 04; the client side (`subspace exit`) in 05 §12 and 12.
- `node transfer <node> <username>` (`node.transfer`, `master/hostctl/commands.go:443-464`): the
  new owner must be allowed in the node's tranche and own fewer than 100 nodes. The new owner may
  be a `service` account (this is how midway's node gets its service owner, §13.4). If the
  owner actually changes, the node's live certificates (§13.2.8) are retired into
  `revoked_certs` (fallback NotAfter now + 7 days) in the same commit.
- `node demote <node> <tranche> [-force]` (`node.demote`, `master/hostctl/commands.go:465-505`): set the
  tranche, allocate a new IPv4 address in it (§13.10, round robin, updating the tranche's
  `last_ip4`), clear `mesh_ip6`, and retire the node's certificates as for a transfer.
  **(round 9)** The address the node leaves is appended to its `held_ip4` with `until` = now +
  24 h, and entries already past their time are dropped (`coord.HoldIP4`, §13.2.8), so no other
  node is given the old address for a day (§13.10).
  Prints `<node> moved to <tranche> with address <ip>; it renews its certificate
  automatically`. The store refuses non-demotions, moves out of a gate tranche and moves that
  would strand a route (§13.2.8). The node keeps its name. **(changed in v0.5.22)** If it would answer from the new
  tranche for the short name of a record that it doesn't answer for from the one it is in (04 §5.1; `db.HiddenRecords`,
  `master/db/db.go:1169-1185`), the move is refused: `in <t> the node would answer for the short name of the dns record
  <r1>, <r2>, on the nodes that reach it: rename the node first (master node rename), or move it all the same
  with -force`. With `-force` it is made, and a line is printed for each such record: `  note: it now answers
  for the short name of the dns record <r> on the nodes that reach it: use the full name, or rename the node`.
  `status` goes on naming such nodes (§13.6.1). The check is the host command's; the store itself takes the
  move.

Renames, transfers and demotions change the node's identity (name, owner, tranche) without
reissuing its certificate; all three retire every certificate the node holds, so they are
listed in `revoked_serials` at once and relays (07/08) and midway (11) refuse them. The node
learns of the change from a 409: a certificate that is in `revoked_certs`, or that
has expired, is good for `/node/renew` only and gets 409 on every other call
(`master/coord/renew.go:168-192,231-272`; 03 §7), and the client answers a 409 by renewing.

### 13.6.5 Pinholes

- `pinhole add <from-node|tranche:NAME> <to-node> <ports> -reason TEXT [-expires 30d]`
  (`pinhole.add`): ports parsed as in policy (`tcp/22`, `udp/53-54`, `tcp/*`, `*`,
  comma-separated). `-expires` is `<N>d` or a Go duration; at most 90 days (§13.2.9). `N` is a whole
  number from 1 to 36 500, here and in `route add -review`; anything else is `bad duration
  "<value>"` (upstream ignores what follows the leading number: `1.5d` is one day; the upper bound is
  new in v0.5.21; `parseDays`,
  `master/hostctl/commands.go:1078-1091`). Prints `pinhole <id[:8]>: …`.
- `pinhole list`: `ID FROM TO PORTS EXPIRES REASON` (expired ones included).
- `pinhole revoke <id-prefix>` (`pinhole.revoke`): the prefix must match exactly one pinhole.

### 13.6.6 Policy

- `policy show`: the policy with names (`{"rules":[{"from":"user:alice","to":"self","ports":
  ["tcp/*","udp/*"]}]}`), indented JSON; rules carry `ssh_as`, `require_touch` and (new)
  `ssh_forwarding` when set. Dangling ids print as `<ref> (missing)`.
- `policy set <file.json> [-moved]` (`policy.set`; `-moved` is new in v0.5.19 and may stand before or
  after the file; the command line sends the file's content, not its name,
  `master/cmd/master/main.go:521-525,553-568`): strict JSON (unknown fields rejected) of the named
  form; names resolved to ids; `ports` strings parsed as above; a rule with `ssh_forwarding`
  but no `ssh_as` is refused (`rule <n>: ssh_forwarding needs ssh_as`). Replaces the whole
  policy. **v0.5.18** (`ParseNamedPolicy`, `master/coord/policynames.go:309-391`;
  `Policy.CheckNew`, `core/policy/policy.go:91-112`), each refusal prefixed `policy JSON: ` where
  it is about the file:
  - the file must hold **one JSON value and nothing after it** but white space (`data after the
    first JSON value`): a second policy appended to the file was silently ignored before;
  - every object key must be one of the documented names **spelled exactly** (`rules`; `from`,
    `to`, `ports`, `ssh_as`, `require_touch`, `ssh_forwarding`), else `unknown key "<k>"`: Go's
    decoder alone takes `SSH_AS` for `ssh_as`, and a reader of the file does not;
  - no key may appear twice in one object (`key "<k>" given twice`: the decoder alone takes the
    last); nesting deeper than 16 is refused (`nested too deep`);
  - a rule with `ssh_as` or `ssh_forwarding` whose `ports` do not include tcp/22 is refused
    (`rule <n>: ssh_as and ssh_forwarding need tcp/22 in the rule's ports`; 04 §2.2).

  A policy **stored** before these checks is not checked again when it is loaded: it stays in
  force, a rule without tcp/22 in it grants no login, and `master serve` logs at start ``the
  stored policy is in use, but `master policy set` would refuse it as it is`` with the problem
  (`master/cmd/master/main.go:335-337`).

  **Names that moved (new in v0.5.19; `CheckNamesNotMoved`, `master/coord/policynames.go:174-229`;
  `cmdPolicySet`, `master/hostctl/commands.go:1093-1124`).** The stored policy means nodes, by id; the
  file names them, and a node's name is its owner's to change (§13.6.4). A freed name can be another
  node's by the time the same file is set again, and its rule would go over to that node. So the whole
  policy is refused if, for any rule `i` of it whose `to` is a node `N`, now called `n`:

  - some other node `B` that the **stored** policy names had the name `n` when that policy was set: by
    `node_names` (§13.2.14) if it lists `B`; if it doesn't, or the row has none, by the names `B` is known to have
    given up (its `held_names`, whether or not their time is over);
  - and it is **not** so that the stored policy has rule `i` in exactly the stored form already **and**
    the new policy keeps every rule of the stored one whose `to` is `B`. (That exception lets what
    `policy show` prints after renames be set as it is. If a rule of `B` is missing, the file may be
    from before the name changed hands.)

  The refusal is `rule <i>: node:<n> is another node than before. The one that had the name is now called
  <b> (<owner>'s, in <tranche>); the one that has it now is <owner>'s, in <tranche>. If the rule is for
  the first of them, write node:<b>. If every name in the file is the one its node has now, as policy
  show prints them, run it again with -moved`. With `-moved` a name means the node that has it now, and
  nothing of this is checked. A coordinator whose operators write rules by node name MUST NOT let a rule
  pass to another node unsaid when the same file is set again.

  On success it prints `policy updated: <n> rules`, and (new in v0.5.19) for each node the new policy
  names and the stored one did not, in the order of the rules, `  node:<name> is new in it: <owner>'s, in
  <tranche>, <mesh_ip4>` (`NodesNewInPolicy`, `master/coord/policynames.go:238-244`). The names of all
  nodes the policy names are recorded in the same commit.
- `policy test <from-node> <to-node> <proto/port>`: prints `ALLOW|DENY <from> -> <to> <port>
  (step: <step>)` and the reason (04).

### 13.6.7 Routes

- `route add <label> -to NODE:PORT [-https] -access public|user|mesh [-users a,b] [-groups g]
  -paths /p,/q [-methods GET,POST] [-body-limit 1048576] [-rate 10/s] [-jail 20/10m]
  [-cross-origin] [-compress] [-review 180d] [-gate-node NODE]` (`route.add`): scheme `http`
  unless `-https`; review = now + `-review` (`<N>d` or a duration, as in §13.6.5; ≤ 180 days); gate =
  `-gate-node`, or the only gate tranche (error if there are zero or several). **(new)** A target
  port of 22 is refused (`a route can't target port 22: routes carry HTTP, not SSH`,
  `master/hostctl/commands.go:734-739`). `-methods` is upper-cased; `-cross-origin` and `-compress` set the
  new fields; `-rate`, `-jail` and `-methods` values that don't parse, and a `-jail` of more than 876000h
  (v0.5.22), are refused (§13.2.10). `geo` and `deny_anonymizers` cannot be set from the CLI.
- `route list`: `ROUTE TARGET ACCESS PATHS RULES STATUS REVIEW BY`. RULES joins the
  methods with `+`, `rate <r>`, `jail <j>`, `cross-origin`, `compress`, or `-`; STATUS shows
  `not served (rules; see status)` for an active route whose rules don't parse. A route stored before v0.5.22 with a
  jail of more than 876000h is such a one from the first start of v0.5.22 on: it is not served until `route
  edit -jail` corrects it.
- `route edit <label> [-paths /p,/q] [-methods GET,POST] [-body-limit N] [-rate 10/s]
  [-jail 20/10m] [-cross-origin=true|false] [-compress=true|false]` (`route.edit`,
  `master/hostctl/commands.go:1349-1401`): changes only the rules given (an empty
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
  segments are read only as far as `-n` needs (`master/hostctl/commands.go:629-677`). Deleted segments are
  gone.
- `backup [-dir DIR] [-keep N]`: §13.3.4.

### 13.6.9 Releases

`release list`, `release publish <dir>`, `release offer <version>`: see 10
§5. Releases live in `<data>/releases` on disk, not in the store (no audit rows). A new network has
none until one is published. A release is the client (`subspace` for
darwin/arm64, linux/amd64 and linux/arm64) with a signed manifest (no signed one of v0.6.0 was at hand, 10 §1.2): upstream's
`scripts/publish.sh` brings the signed release to the coordinator host and runs `master release
publish` there as the service user (10). The manifest lists no `master`, `relay` or `midway`
binary; those are installed from `scripts/deploy-next.sh` builds (§13.9, deployment notes).

**(changed in v0.5.19)** Publishing keeps the newest **four** releases (three before) and, if it is older
than those, the one on offer; the others are removed from the disk (`removed an old release`;
`releasesKept`, `master/coord/release.go:223-246`). Beside each `subspace` binary of a release that is or
was on offer stand the **deltas** to it from the same binary of the earlier releases kept,
`<data>/releases/<version>/<os>-<arch>/subspace.<SHA-256 of the old binary, hex>.delta` (mode 0644; an
empty file: tried, and the whole file is smaller). They are made after the release is on offer, by a job
of the server (§13.9), so `release publish` and `release offer` don't wait for them; the store, its
backups and the signed files hold nothing of them, and deleting one costs only bytes on the network
until it is made again. Layout, rules and log lines: 10 §5.1, §5.4; how a node is sent one: 10 §4.4.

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
  `master/hostctl/relay.go:39-43,273-292`): stores a new relay ticket key that signs from now
  on; relays keep accepting the previous one for `--overlap` (0 to 24 h, default 24 h; 0
  refuses it from each relay's next sync), and every node gets a new map at once. Prints
  `relay ticket key rotated; relays accept the old key for <d> more` or `… relays refuse the old
  key from their next sync` (01 §8.2, 08). The new key signs because it is made the newest one, also
  when a key before it is dated later than now; with an overlap of 0 it carries no `not_before`
  (v0.5.21; §13.2.13).
- `config show`: the six deployment variables as stored (`relay_domain` shows `(not set)`) and,
  **since round 9, a seventh line for `hardware_keys`**, one per
  line, the name left-justified in 17 columns and then the value, in the order `control_host`,
  `webauthn_rp_id`, `mesh_domain`, `mesh_cidr`, `gate_domain`, `relay_domain`, `hardware_keys`
  (`master/hostctl/relay.go:312-328`). `hardware_keys` shows `enforce`, `warn`, or, on a store no
  server of v0.5.15 or later has started on, `(not recorded: this store predates the setting; master serve
  records it at its next start. Not enforced until then)`. A program that reads this output
  MUST accept the extra line. It reads the store, so after `config set gate_domain` it
  shows the new value while the running coordinator still serves the old one.
- `config set relay_domain <domain>` (`config.set`): lowercased, trailing dot removed;
  `Deployment.Check` must pass, (v0.5.18) a value that differs from the stored one must not lie
  inside `webauthn_rp_id` (§13.1 rule 8; `master/hostctl/relay.go:358-367`), and every configured relay endpoint host must remain valid under
  the new domain. Prints `relay_domain = <domain>`.
- `config set gate_domain <domain>` (`config.set`; **new since v0.6.0-next**, upstream `2b5e305`;
  `master/hostctl/relay.go:330-357`): lowercased, trailing dot removed; `Deployment.Check` must pass
  with the new value (§13.1: a valid domain, not inside `mesh_domain` nor containing it, not
  containing `control_host` or `webauthn_rp_id`, not inside `webauthn_rp_id`, not overlapping
  `relay_domain`), and the store refuses it while a DNS record would override the new domain
  (§13.1). Prints `gate_domain = <domain> (restart master to publish routes under it; point
  *.<domain> at the gates first)`. Nothing else is written: routes keep their labels and move to
  `<label>.<domain>` when the coordinator next starts (11 §2.4).
- **(round 9)** `config set hardware_keys enforce|warn [-force]` (`config.set`;
  `setHardwareKeys`, `master/hostctl/keyrule.go:59-103`): turns the hardware-key rule for
  superadmins and admins on or off (§13.2.4). It takes effect with the commit, sessions
  included; no restart. It works with or without a running server.
  - A value other than the two: `hardware_keys "<v>": want enforce or warn`. The value it
    already has: prints `hardware_keys is already <mode>` and writes nothing.
  - `warn`: prints `hardware_keys = warn: the hardware-key rule is NOT enforced; superadmins and
    admins register and sign in with any key that verifies them. master serve says so at every
    start.`
  - `enforce`: **refused without `-force`** when no active superadmin has a usable hardware key
    while at least one has some usable key: `no superadmin has a hardware key: enforcing now
    locks every superadmin out (<names> could sign in until now). Have one add a hardware key on
    the account page first (master status lists who has none), or enforce anyway with -force and
    let them back in with: master recover NAME` (`<names>`: the superadmins with a usable key,
    by name, joined with `, `). Otherwise it prints `hardware_keys = enforce: superadmins and
    admins register and sign in with attested hardware keys of approved models only, from now.
    Their sessions made with other keys have ended.`; then, when some active superadmin or admin
    has no usable hardware key, `Without a hardware key, and refused until they register one:
    <names>` and `  for each: master recover NAME   (prints a registration link)`; then either
    `No server is running: whether master serve has attestation roots and approved models is in
    its command line (-attestation-roots, -allowed-aaguids-file); without both, nobody can
    register a hardware key.` or, when the running server lacks either, `WARNING: this server has
    <attestation roots|no attestation roots> and <n> approved model(s): nobody can register a
    hardware key until it has both (docs/operations.md, Hardware keys).`

  A replacement coordinator MUST NOT let the rule be switched on in a way that leaves no
  superadmin able to sign in without the operator saying so explicitly, and MUST end the
  sessions the rule no longer allows at the moment it is switched on.
- Any other variable: `"<name>" can't be changed after init; only relay_domain, gate_domain and
  hardware_keys can` (**text changed in round 9**). Fewer or more than two arguments: `usage:
  config set relay_domain|gate_domain <domain> | hardware_keys enforce|warn` (**changed**). The
  `-force` flag is accepted with every `config set` and only read for `hardware_keys`.

### 13.6.11 DNS (`master/hostctl/dns.go`)

Name parsing (`dnsName`, `master/hostctl/dns.go:54-79`): the input is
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
- **(new in v0.5.19)** `dns set`, `dns add` and `dns remove` also print, for each node that answers for
  the record's short name before the record does (04 §5.1), `  note: node <n> (<owner>'s, in <tranche>)
  answers for this record's short name on the nodes that reach it: rename the node, or use the full name
  <record>` (`master/hostctl/dns.go:204-215`; `db.NodesHidingRecord`, `master/db/db.go:1187-1204`). The
  record is made all the same.
- `dns comment <name> <text...>` (`dns.comment`): empty text clears it.
- `dns delete <name>` (`dns.delete`).
- `dns preview <node>`: the operator-defined records that node's map carries, with their
  answers as that node gets them, and where its other names go.
- `dns upstream`: shows the list, `(default)` or `(set)`, comment and who/when; `dns upstream
  set <ip[:port]>[,...] [-comment TEXT]` (port 53 when omitted), `dns upstream default` (deletes
  the row), `dns upstream off` (all `dns.upstream`).

### 13.6.12 `repair`, `key-policy` and the key-policy files (new in round 9)

Two commands joined `init`, `serve`, `restore`, `install` and `version` as commands of the
binary itself (`master/cmd/master/main.go:49-57,71-93`). They are not host commands: they don't
go through the control socket and work without a server.

- `master repair [-data DIR] [-accept-lost-commits]`: §13.3.5.
- `master key-policy [-attestation-roots FILE] [-allowed-aaguids UUID,...]
  [-allowed-aaguids-file FILE]` (`cmdKeyPolicy`, `master/cmd/master/attestation.go:137-161`):
  reads the three settings exactly as `master serve` would (§13.8), without a store or a server,
  and prints `attestation roots: <n>, approved models: <n>`, followed by `no key can be
  recognised as a hardware key until there is at least one of each` when either number is 0.
  It fails (exit status 1, `master: <error>`) wherever `master serve` would refuse to start on
  the same settings, and on a positional argument (`key-policy: unexpected argument "<arg>"`).
  An install script runs it on new files before it puts them in place and restarts the server,
  because the server does not start on a file it can't read.

**The two files (normative for a drop-in coordinator host).**

- **Attestation roots** (`-attestation-roots`): a PEM file. Blocks whose type is not
  `CERTIFICATE` are skipped and text outside blocks is ignored (so the file may carry
  comments); each `CERTIFICATE` block must parse as an X.509 certificate
  (`-attestation-roots: certificate <k>: …`). A file with no certificate is valid and means
  "no roots".
- **Approved models** (`-allowed-aaguids-file`): text, read line by line. `#` starts a comment
  that runs to the end of the line. What remains is split at commas, spaces and tabs; each item
  is an AAGUID written as a UUID: 32 hexadecimal digits, with any `-` removed first, in either
  case. Errors name the file and line: `-allowed-aaguids-file: <file> line <n>: "<s>" is not an
  AAGUID (32 hex digits)` or `… is not an AAGUID: <hex error>`. The models are added to those of
  `-allowed-aaguids` (comma-separated, same form, blanks around items ignored); duplicates count
  once.
- Either models option without `-attestation-roots` is an error: `-allowed-aaguids and
  -allowed-aaguids-file need -attestation-roots: an AAGUID that no attestation vouches for is
  whatever the client says`. A file that is named must exist.

**What `master install` adds (`master/cmd/master/install.go:17-24,81-139,294-299`).** The
installed unit starts the server as `/usr/local/bin/master serve -data /var/lib/master -env
/etc/master/.env -attestation-roots /etc/master/attestation-roots.pem -allowed-aaguids-file
/etc/master/allowed-aaguids` (it was the first three arguments only at `2b5e305`), and `install`
creates both files when they don't exist: owner root, the service user's group, mode 0640,
holding comments only (no certificate, no model; upstream ships neither). A file that exists is
never touched, and a link is not followed. Until an operator fills both in, the server can
recognise no hardware key. The unit also gained sandboxing directives in round 9; the unit text
is in 12 §12.6.3.

---

## 13.7 KEK and keys at rest (normative (data-compat))

Source: `master/ca/kek.go`, `master/ca/ca.go:95-124,231-263`.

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
  `unsealSuite`, `master/ca/ca.go:231-263`; 06 §2.5). It was an Ed25519 seed up to v0.5.14, which
  is why an old-generation store doesn't open (§13.5).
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

Source: `master/cmd/master/main.go:385-491`, `master/cmd/master/listen.go`,
`master/cmd/master/nodeaddrs.go`, `master/coord/meshtls.go`, `core/ratelimit/*.go`, `core/acme/*.go`.
TLS requirements toward nodes (client-certificate verification, 409 identity rules, SNI) are in
01 and 03.

- One HTTPS listener (default `:443`) serves the web UI and the node API. **TLS 1.3 only**
  (`MinVersion` TLS 1.3, `master/cmd/master/listen.go:192-197`): a client, relay or midway that
  can't negotiate TLS 1.3 can't reach the coordinator. ALPN `h2`, `http/1.1` (plus `acme-tls/1` when ACME is used). Client
  certificates are requested and verified per 01 §5.1 (`c.TLSClientAuth`; at most four of them since
  v0.5.21). HTTP server limits
  (`master/cmd/master/listen.go:23-166`): header read 10 s, idle 2 min, and the limits on headers, frames and
  streams of the next item. There is no
  whole-request read or write timeout (a sync is a long-poll); request bodies have their own
  deadline where they are read (02, 03), and 2 s once a handler has answered without reading
  them (below).
- **What one connection and one address may ask for (changed in v0.5.22;**
  `master/cmd/master/listen.go:23-166,281-330`**).**
  - Request **headers** hold at most **16 KiB** (64 before); a request with more gets **431** (03 §2.1 has
    the particulars). Over HTTP/2 the
    limit is announced as well (`SETTINGS_MAX_HEADER_LIST_SIZE`), and a client that heeds it doesn't send the
    request at all.
  - **HTTP/2 streams:** a connection whose client certificate is one the node pool takes (a node's current
    one, below), whether or not there is room for it in the pool, may have **32** requests open at a time; any
    other connection (browsers, enrollment, a node whose certificate is good for renewing only) **4** (32
    before). Which of the two it is, is settled by the TLS handshake (`splitHTTP2`,
    `core/ratelimit/conn.go:1128-1141`) and announced before the first request. A client MUST go by the
    `SETTINGS_MAX_CONCURRENT_STREAMS` it is sent and MUST NOT count on 32.
  - **What counts as an open request (changed in v0.6.0;** `handedConn`, `master/cmd/master/h2conn.go:18-237`**).** The
    listener reads each HTTP/2 connection frame by frame. A request counts until its handler is done and its stream has
    ended, whether or not the client gave it up, and the next `HEADERS` frame waits, with all behind it, until there is
    room: 32 in the node pool, 4 otherwise. A request over the number the client was told waits 50 ms and is then left
    to the server to refuse. Requests the server refused by itself count until no request is open on the connection; if they
    are in the way for 2 s, the connection is closed. The 2 min without a request are counted here too, and end the
    connection with `GOAWAY`.
  - **Fields (new in v0.6.0):** at most 224 in a request, and as many names in `Trailer`; more gets 431
    (`master/cmd/master/listen.go:40-47,78-83`).
  - **Pace of reading outside the node pool (new in v0.6.0;** `master/cmd/master/listen.go:221-233`,
    `core/ratelimit/conn.go:89-100`**):** 16 KiB at once and then 1 KiB every 250 ms for each client address, twice
    that for an IPv6 /56, four times for a /48 or an IPv4 /24, four times all of it while at most an eighth of the
    anonymous pool is in use; past it 2 KiB of each connection every 500 ms. Pending connections are not paced.
  - **Frames** hold at most 16 KiB (`SETTINGS_MAX_FRAME_SIZE` 16,384, the least the protocol allows; 1 MiB
    before). A connection without a node's certificate may have sent 64 KiB of request bodies that no handler
    has read yet, on one stream and on all (1 MiB before); flow control holds the rest back.
  - **Pace of requests outside the node pool** (`paced`): 100 at once and then one every 50 ms (20 a second)
    for each client address (an IPv4 address or an IPv6 /64), twice that for an IPv6 /56, four times for a /48
    or an IPv4 /24. A request past it is answered like any other, **500 ms later**; none is refused for it,
    and giving the request up does not end the wait (since v0.6.0 it is not handled after it). A client that enrolls or shows the pages never comes near
    it. The numbers are upstream's; a client SHOULD NOT take an answer that is half a second late for a
    failure.
- **Every HTTP route is in one table, with who may call it (new in v0.5.22; informative;**
  `master/routes/routes.go:20-92`**).** Pages, their API, the node, gate and relay API and the port-80
  listener register each route for anyone, a signed-in user, a node, or a node that may renew, and the caller
  is asked for before the route's handler runs. A route without such a test refuses every call with 403
  `forbidden`; there is none. Who may call what did not change (02, 03, 08, 11).
- **Connection pools (informative for numbers; `core/ratelimit/conn.go:15-112,253-287,334-384,420-700,1024-1287`,
  `core/ratelimit/history.go:11-123`, `core/ratelimit/stall.go:18-312`,
  `master/cmd/master/listen.go:199-363`, `master/cmd/master/nodeaddrs.go:19-91`, flags
  `master/cmd/master/main.go:291-294`).** Each listener (the port-80 one too) wraps its TCP listener
  (not the TLS one) in `ratelimit.Listener`; the HTTP server's `ConnState` and `ConnContext` hooks
  tell it what each connection is and does, and its handler is wrapped by `CutStalls`. Every
  connection starts *pending* and is classified at its first request:
  - **Accept rate:** new connections per client address are rate-limited (tiered: per address a
    burst of `max(64, -max-conns-per-client)` and one more every 125 ms, i.e. 8/s; four times that
    per IPv4 /24 or IPv6 /48). One over its rate is closed on arrival and displaces nobody.
  - **Node pool:** a connection whose TLS handshake showed a client certificate that verifies (01
    §5.1) **and**, at its first request, is the current, unexpired certificate of a node still on
    record (`ConnNode`, `master/coord/renew.go:106`; deleted nodes, retired and renew-only
    certificates are served as anonymous); at most `-max-conns` (1024), `-max-conns-per-client`
    (64) and **8 per node**. Never displaced or expired by the pool (the server's 2-minute idle
    timeout applies); one that doesn't fit is served as anonymous (`node_pool_full`).
    **New in round 9** (`master/cmd/master/listen.go:237-262`): (a) all the nodes of **one owner**
    together hold at most `max(max-conns/4, min(max-conns, 200))` node connections (256 by
    default; 200 is two for each of the 100 nodes a user may own), one over being served as
    anonymous; (b) every **30 s** each node connection is judged again by `ConnNode`: one whose
    node was deleted, or whose certificate was retired or has expired, leaves the node pool and
    is served as an anonymous connection from then on (its age counted from that moment; closed
    if the anonymous pool has no room for it), and a node whose owner changed is counted under
    the new owner; (c) a write of a response on a node connection that makes no progress for
    **2 min** closes the connection (anonymous connections: 15 s, below). Every request is
    still checked where it is served; (b) is about the place in the pool only.
  - **Anonymous pool:** every other connection after its first request. At most
    `-max-anon-conns` (1024) and `-max-anon-conns-per-client` (8). Closed after 15 s idle, at the
    first idle moment past 60 s, at 5 min regardless, and as soon as one write of a response has
    made no progress for 15 s (`CutStalls`: writes are handed on in 32 KiB pieces and each must
    finish in time; on HTTP/2 the response is flushed and timed when the handler returns; a
    handler that waits before writing, such as a long-poll, is not timed while it waits). When
    full, a newcomer displaces the connection idle longest, else an active one past 60 s, else the
    oldest connection of the **allocation** (an IPv4 /16 or IPv6 /32; counted since round 9),
    and in it of the network (/24 or /48 first, then narrower), holding the most anonymous
    connections, if the newcomer's own allocation (inside one allocation: its own network) would
    hold fewer even with it counted; a client at
    its own limit displaces its own. An allocation has no limit of its own in any pool (a fleet
    in one provider's range is not capped); it only decides who makes room when a pool is full.
    **Unread request bodies (new in round 9, any connection; `endBody`,
    `core/ratelimit/stall.go:139-191`):** on HTTP/1, when a handler has answered without reading
    the request body to its end (a refusal, a rate limit, no such page), the rest of the body
    has **2 s** to arrive and at most 256 KiB of it is read; a body that is there in time leaves
    the connection usable, otherwise the answer goes out with `Connection: close` and the
    connection is closed. No time at all is given when the handler's own read of the body
    failed, when the client sent `Expect: 100-continue` and the handler read nothing, or when
    the handler asked for the connection to be closed. (On HTTP/2 the stream is reset.) A client
    SHOULD send a request body together with its headers; one that sends it later may find the
    connection closed after a refusal.
  - **Pending:** a quarter of `-max-anon-conns` (at least 16; 256 by default), closed 15 s after
    accept; per client the larger of the two per-client limits (64 by default), so every node
    behind one address can reconnect at once. **Node address reserve:** a quarter of the pending
    slots (64) is kept for client addresses that hold a node-pool connection or held one within the
    last hour; other connections can't take those slots or displace their holders. Room for a
    newcomer comes from the **allocation** (IPv4 /16, IPv6 /32; since round 9) holding the most
    pending slots, then from the network in it holding the most (widest prefix first), and
    within one address from a connection that has sent nothing before one in its handshake; a
    newcomer whose allocation (inside one allocation: whose network) would then hold more than
    the victim's is refused instead. Ties between
    two allocations, and then between two networks (/24 or /48), go against the one with the
    larger **pending history**: a count per
    network, and since round 9 also per allocation, of pending connections it opened, halving
    every 10 minutes, from which a connection
    that reached its first request is taken off again by the share of 2 s it did not spend pending
    (a quick handshake counts next to nothing; one that took 2 s or more, or was closed while
    pending, counts in full). The history keeps the **262,144** networks counted most recently
    (`historyKeys = 1 << 18`, a pointer-free table keyed by a keyed hash) and, in a table of
    their own, the **65,536** allocations counted most recently (`wideHistoryKeys = 1 << 16`:
    every IPv4 /16 fits). On a remaining tie the
    newcomer is refused, except that a connection pending for 5 s (`Idle/3`) or more gives way to
    anyone. **Per-owner node addresses:** an address counts as a node address for at most the last
    4 addresses of each node, and one owner's nodes together keep at most `max(reserve/4, 4,
    min(nodes with an address, reserve/2))` addresses (16 to 32 by default); past that the owner
    gives up the oldest address of its node with the most. Since round 9 several nodes may keep
    the same address (an office, a home), each under its own cap and its owner's: the address
    stays a node address while any of them keeps it, and a node that moves on takes it away for
    itself only. The node addresses (address, node id,
    owner, time; one entry for each node that keeps an address) are written to `<data>/node-addrs.json` (mode 0600, through a temporary file) every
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
  (`master/ca/ca.go:511-545`, `master/coord/meshtls.go:19-54`). `master serve` issues one
  before listening (startup fails if the root can't be unsealed or signing fails); the hourly
  maintenance job issues a new one when ≤ 10 days (a third of the lifetime) remain. Each issue
  unseals the root briefly, writes nothing to the store (no audit row) and logs
  `issued mesh TLS certificate`. Every restart therefore changes the mesh certificate and key;
  nodes don't pin it, only the root.
- **What a hardware key is (rewritten in round 9; `master/cmd/master/attestation.go:24-135`,
  `master/cmd/master/main.go:295-297,364-366`).** Three flags of `master serve` say which new
  keys are recorded as hardware keys; they no longer say who needs one (that is
  `hardware_keys`, §13.1, §13.2.4). `-attestation-roots FILE` names a PEM file of
  authenticator vendors' attestation root certificates; `-allowed-aaguids UUID,...` and **(new)**
  `-allowed-aaguids-file FILE` list the approved authenticator models, and both add up
  (file formats and errors: §13.6.12). The server *has roots* when the file holds at least one
  certificate, and *can recognise a hardware key* when it has roots and at least one model.
  - With roots, every registration asks the browser for `attestation: "direct"`, whatever the
    user's role, and the key's `kind` is recorded: `hardware` or `passkey` (§13.2.4). **A key
    that sends no attestation, or one that chains to no root, still registers, as a
    `passkey`** (at `2b5e305` it was refused for every role once roots were given). Without
    roots the request says `"none"` and `kind` stays empty.
  - With roots but no model, no key is a hardware key (a vendor's root also signs for models the
    operator never chose).
  - Under `hardware_keys = enforce`, a registration for a superadmin or admin also asks for
    `authenticatorSelection.authenticatorAttachment: "cross-platform"` (02).
  - Keys registered earlier are not re-classified: a key keeps the `kind` it registered with,
    and one from before roots were given has none. To be recorded as a hardware key it is
    registered again (§13.2.4).
  - Default: none of the three, so no key is a hardware key. A network whose `hardware_keys` is
    `enforce` then has no superadmin or admin who can register or sign in, which start-up and
    `master status` report (§13.5 step 7, §13.6.1).

  A roots or models file that someone other than root or the service user could change is
  reported at start, at error level, not refused (§13.5 step 7).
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
    A stored certificate is reused if it covers the name and is not yet due for renewal. **(v0.5.22)** One
    that is due but covers the name and is within its dates is served from the start as well, until there is
    another (`core/acme/manager.go:230-238,365-369`).
  - Renewal: 30 days before `NotAfter`, but never earlier than when a third of the
    certificate's lifetime remains: `NotAfter − min(30 days, (NotAfter − NotBefore)/3)`
    (`core/acme/manager.go:356-358`). The manager re-checks at the renewal time but at least
    every 12 h (and at least 1 min apart); failures retry with backoff 1 min doubling to 1 h
    (`core/acme/manager.go:299-340`).
  - **What is taken from the CA (new in v0.5.21).** A certificate that is not good for every name
    asked for is refused (`acme: the CA issued a certificate that is not for every name asked for:
    …`): the one held goes on being served and stays the stored one, and the order is made again
    after the back-off (`core/acme/manager.go:261-265,377-385`). One that is due for renewal at the
    moment it is issued (this host's clock is ahead, or the CA dated it in the past) is stored and
    served, and the next is asked for after the same back-off, 1 min doubling to 1 h, not at once
    (`acme: <name>: the certificate just issued is already due for renewal; is this host's clock
    right? (trying again in <d>)`; `core/acme/manager.go:319-326`). A coordinator SHOULD do the
    same: ordering again without a pause uses up the CA's rate limit.
  - **One that has ended or not begun (new in v0.5.22).** A certificate from the CA whose `NotBefore` is later
    than now, or whose `NotAfter` is not, by this host's clock, is refused **while the one held is valid**:
    neither served nor stored (`acme: the CA issued a certificate that isn't valid now; the one held stays in
    use; is this host's clock right?: it is for <from> to <to>, and here it is <now>`). The next is asked for
    when the one held ends, but after 1 min at the least and 12 h at the most, not after the back-off. If none
    is held, or the one held is not valid either, the new one is stored and served, since it may be this clock
    that is wrong (`core/acme/manager.go:210-212,266-271,313-317`). A coordinator SHOULD do the same.
  - **One that can't be stored (new in v0.6.0)** is served all the same (`acme: <name>: the certificate is in use, but it
    can't be stored: after a restart there would have to be another: <err>`). The write is tried again after 1 min,
    doubling to 1 h, and no new order is made for it (`core/acme/manager.go:272-297,327-329`). Up to v0.5.22 each
    failed write led to another order.
  - **The account (v0.6.0)** is logged when a certificate is asked for: `acme: account <URL>`
    (`core/acme/manager.go:453`). An operator can name it in the `accounturi` of a CAA record (RFC 8657), so that no
    other account gets a certificate for `control_host` from a CA that heeds it (`docs/operations.md`).
  - While an order is in progress the CA is asked again after its `Retry-After` (seconds or an HTTP
    date), held between 1 s and 60 s, or after 2 s without one (`core/acme/client.go:49-51,631-650`;
    v0.5.21: a number too large for a time counts as 60 s).
  - A TLS-ALPN-01 hello whose server name is not a DNS host name is refused before
    any lookup, and the name is quoted in the error (`core/acme/solver.go:95-104`).
  - Until a certificate exists, TLS handshakes for normal clients fail (`acme: no certificate
    yet for …`).
  - **(new) The ACME client talks only to the directory's origin** (`checkURL`,
    `core/acme/client.go:98-149`): every URL the server hands it (directory entries, `Location` headers,
    order, authorization, challenge and certificate URLs) and every redirect it would follow must
    have the directory URL's scheme and host (port included), compared without case, and no
    userinfo; otherwise the request is not sent (`acme: server sent a URL outside
    <scheme>://<host>: "<url>"`). At most 10 redirects. midway uses the same client (11).
    **(v0.5.21)** The directory URL itself (`-acme-directory`) has to be `https`, as RFC 8555 §6.1
    asks, unless its host is a loopback address or `localhost`: with another, no request is sent and
    every order fails with `acme: the directory URL must be https: "<url>"`, which is logged and
    tried again like any failure; `master serve` itself starts.
- HTTP listener (default `:80`, only in ACME mode; `-http-listen ""` disables): serves
  `/.well-known/acme-challenge/` for HTTP-01 and answers every other request with **301** to
  `https://<control_host><request URI>`. Header read 5 s, request read 10 s,
  response write 10 s, idle 30 s, headers ≤ 16 KiB, and the same connection limits as the HTTPS
  listener (`master/cmd/master/listen.go:181-187`). Since v0.6.0 the paces of requests and bytes are the same too, and the
  301 has no body and no `Content-Type`.
- **Stopping (changed in v0.6.0;** `master/cmd/master/main.go:470-487`**).** At SIGTERM or an interrupt the server answers
  every long poll that waits with 503 and `Retry-After: 1` (`StopPolls`, `master/coord/coord.go:245`; 03 §5.4, 08 §4,
  11 §2.3), closes connections without a request, and gives the other requests up to 10 s.
- `-dev`: plain HTTP on loopback, no TLS; the node API routes exist but every node call fails
  with 401 `node certificate required` (no TLS, so no client certificate); no mesh TLS
  certificate is issued at startup (the maintenance job still issues one, unused).

---

## 13.9 Background jobs (informative except where noted)

| Job | Where | Schedule | Effect |
|---|---|---|---|
| Intermediate rotation | `coord.RunMaintenance` (`master/coord/coord.go:387-440`) | At start, then hourly | For every tranche (relay included) whose newest intermediate expires within 30 days, or that has none: sign a new 90-day intermediate (capped at root expiry; new intermediates exclude all IP SANs, 01) and insert it (`ca.rotate`, actor `master:maintenance`). **Normative:** nodes' 7-day leaf certificates are capped at the intermediate's expiry, so a coordinator MUST rotate well before expiry. |
| Mesh TLS renewal | `coord.RunMaintenance` → `EnsureMeshTLS` | At start, then hourly | Issue a new mesh TLS certificate when none exists or ≤ 10 days remain (§13.8). Failure is logged (`mesh TLS certificate renewal failed`) and retried next hour. **Normative in effect:** enrolled nodes and relays can reach the node API only while a valid mesh certificate is served. |
| ACME renewal | §13.8 | | |
| Expiry instants | `coord.RunExpiries` (`master/coord/coord.go:442-477`, `core/policy/policy.go:202-228`) | at each instant; re-armed on every watched commit and at least hourly | At the first instant after now at which a pinhole's `expires_at`, an active route's `review_at` or an active node's `key_expires_at` passes, the live-state counter is raised (so every map version changes and every node long-poll wakes) and gate and relay long-polls are woken; logs `a pinhole, route review date or node key expired; sending new maps`. **Normative in effect:** a coordinator MUST send new maps (and gate and relay configurations) when such a deadline passes. |
| Session and link pruning | `auth.RunMaintenance` (`master/auth/maintain.go`) | At start, then hourly | Delete sessions past `expires_at` (and classical sessions once the cutoff has passed) and registration links that are used or expired, at most 500 rows per commit (`auth.prune`, actor `master:maintenance`). These tables are unwatched: no map changes. |
| Relay usage persistence | on each relay sync (`master/coord/relay.go:190-214`) | | Persist the report when it is the relay's first report since this process started, or ≥ 1 h since the last write, or its `day` or `cap_reached` changed and ≥ 1 min since the last write (`relay.usage`). `relayusage` is unwatched, so the write raises no map version and wakes no long-poll. |
| Release deltas | `coord.RunReleaseDeltas` (`master/coord/releasedelta.go:48-178`, started at `master/cmd/master/main.go:387`) | At start, and after every `release publish` and `release offer` made through the running server | **New in v0.5.19.** Makes the deltas to the release on offer that are missing, from each earlier release kept, one after the other (§13.6.9; 10 §5.4): half a second to two of one core each, by the code's own account. Logs `release delta made`. Nothing waits for it, and a node that asks before its delta is there gets the whole file. |
| Long-poll wake-ups | node sync, relay sync, gate config | | Wake on every store commit that changes a watched table (§13.3.1), every change in live node state that maps carry (04, 08) and every expiry instant (above). **(changed in v0.5.19)** A woken node sync builds its node's map only when the change may show in it: an expiry instant, a new ticket key, a live-state change of the node or of a peer its map holds, or a commit that may show in it. What a commit may show in is found by comparing the rows of the two states (04 §7.6); in v0.5.18 every watched commit had every map built. Else the node goes on waiting as if it had been sent the version (03 §5.4; `master/coord/coord.go:658-731`). |
| Peer sets per snapshot | `meshView.visible` (`master/coord/mesh.go:71-132,233-420,434-487`) | on demand | v0.5.18, **changed in v0.5.19.** Who each node's peers are, and with what grants (04 §5 steps 1 and 3), is the policy's answer for one snapshot of the store and the time span it holds for; it is worked out once per node and shared by every view made from that snapshot. A change of live state makes a new view over the **same** snapshot (only the live state and the observed index are taken anew). A commit makes a new snapshot, which **takes over** the answers for every pair of nodes whose two rows say the same as before (certificates and the key that last approved something are not looked at) and asks the policy again for the pairs of the others. It starts empty after a change to a tranche (but for its `last_ip4`), a user, a group, a pinhole, a route or the policy, after the view's time bound has passed, and when over 32 nodes changed. Not observable except in the coordinator's load. What was sent to a node that is no longer in the store is forgotten at the next commit. |
| Journal rotation | on commit | when `journal` ≥ 16 MiB | §13.3.3: rotated files kept 30 days, at most 64. |
| Node address saving | `keepNodeAddrs` (`master/cmd/master/nodeaddrs.go:76-91`) | every minute and at shutdown | **New.** Writes the pending pool's node addresses to `<data>/node-addrs.json` (§13.8). |
| Node pool recheck | `ratelimit.Listener.RecheckNodes` (`core/ratelimit/conn.go:1187-1287`) | every 30 s | **New (round 9).** Node connections whose node is gone or whose certificate is retired or expired give their place in the node pool back (§13.8). |
| Backups | systemd timer `master-backup.timer` (12 §12.6.3) | daily (`OnCalendar=daily`, random delay up to 1 h, `Persistent=true`) | Not in-process. |
| Local backup pruning | `master backup` | each run | §13.3.4. |
| Alerts | none in the binary | | Account-level alerting is deployment tooling, not part of `master`. |

Expired pinholes, routes past review and nodes past `key_expires_at` remain in the store and
are treated as inactive whenever they are read; expired sessions and spent registration links
are deleted hourly. The expiry of entries
in `revoked_certs`, `node_certs`, `service_certs` and `retiredcerts` still raises no map
version: they drop out of `revoked_serials` in maps built after that instant (the coordinator's
cached view is rebuilt then, `master/coord/mesh.go:188-204`), which nodes receive with their next
map.

**Informative deployment notes (upstream `deploy/next/`, `scripts/deploy-next.sh`,
`docs/deploy-next.md`; none of this is part of the `master` binary or of this contract).** The live
next network runs `master`, one relay and `midway` on separate cloud instances, each with a data
volume that outlives the instance; hosts are reached through the cloud provider's session manager
only (no SSH port), binaries are built and copied by `scripts/deploy-next.sh` (10 §7.4), the KEK is
escrowed in a secrets manager and copied to `/etc/master/kek` (mode 0400, owner `master`) at install,
and `backup-upload` copies each backup to object storage. The installed `master.service` is ordered
after `time-sync.target` (12 §12.6.3). Round 9 changed the deployment, not the binary's
interfaces, in these ways: the escrowed KEK and the stored backups are readable only by the
coordinator host's own role, an optional reader role, or a session authenticated with MFA (the
KEK is not replicated; backup versions are kept); the install script is told the SHA-256 of the
checksum list it must find and refuses any other, refuses to run unless the data directory is a
mount point, and makes a new network only when asked to by name (§13.4); the server's unit is
sandboxed and kept from the instance metadata service (a drop-in with `IPAddressDeny`), while
the backup unit, which uploads, is not; the hardware-key files and setting are part of the
deployment's settings (§13.4, §13.6.12); and a registration link is never left in the session
manager's kept output. The client release v0.6.0 reaches the coordinator through the same
object storage and session manager (§13.6.9; 10). From v0.5.19 on the hosts' binaries are built in a
container image pinned by hash, from the commit alone, unless the operator asks for a native build; the
install scripts come from the same commit (10 §7.4). The hosts themselves are set up as before. From v0.5.22
on the deploy script builds only a commit that is part of the public history, unless told to build what is on
disk (`scripts/deploy-next.sh:320-332`).

**In-memory state (informative; all lost on restart):**

| State | Bounds | Where |
|---|---|---|
| Pending enrollments | 10-minute TTL; ≤ 10 waiting per IPv4 address or IPv6 /64, ≤ 40 per IPv4 /24 or IPv6 /48, **(new)** ≤ 160 per IPv4 /16 or IPv6 /32 (an *allocation*; 6to4/NAT64 as the IPv4 they carry), and ≤ 1000 in total. At an address or network cap the oldest waiting request there makes room only once 2 minutes old, else 503. **(new)** At the allocation cap and, after a collected approval, at the total cap, a waiting request *gives way* to the newcomer by one rule (`roomFor`; **tightened in round 9**): compared at the widest of allocation, network and address where the two differ, it gives way at any age if the newcomer's would hold **fewer** than its own with the newcomer counted, only once past 2 minutes if the newcomer's would hold **as many**, and never if the newcomer's would hold more (at `2b5e305` any request past 2 minutes made room). Of those that give way, the one whose allocation, then network, then address holds the most goes first, the older one on a tie. **A start that is refused changes nothing** (round 9): what it would have replaced or pushed out, the device's own earlier request included, stays. One per identity key; approved ones kept (marked collected) until pruned, to answer a repeated approval (02 §3.4–§3.5, §5.2) | `master/coord/enroll.go:35-73,219-480` |
| WebAuthn ceremonies | ≤ 10 000 started without a session, ≤ 16 per client address, ≤ 64 per /24 or /48, **(round 9)** ≤ 256 per IPv4 /16 or IPv6 /32, ≤ 8 per signed-in user. An address, a network or a user at its cap loses its own oldest ceremony once that is 1 minute old, else the begin is refused (`too many sign-in attempts are in progress; wait a minute and try again`). **(round 9)** An allocation at its cap and the full table make room as the enrollment table does: from the allocation (for the table), then network, then address holding the most, its oldest first; at any age for a newcomer whose own would hold fewer with the new ceremony counted, once past 1 minute for one whose own would hold as many, not at all otherwise (02) | `master/auth/ceremony.go:14-60,224-380` |
| Pending SSH touch approvals | 3-minute TTL. **(round 9)** Each approval answers only for the SSH public key and the requester (the local user on the calling node, ≤ 64 bytes) it was asked for; ≤ **4** per requester on a node, that requester's oldest dropped; ≤ 16 for requests that name no requester (older clients); ≤ 64 per node in all, the node's oldest dropped (09) | `master/coord/ssh.go:29-54,321-359` |
| SSH touch windows | keyed by the hash of a random `window_token` handed to the touching caller, for (source node, target node, login), ending 10 min after the touch (no sliding), ≤ 16 open per source node (09) | `master/coord/ssh.go:34-44,79-190` |
| Rate-limit buckets | per node: renew, host cert, service cert, SSH cert, sync, map builds, report changes, relay sync, gate config, release and release file, changes of session token or client version, and **(v0.5.15; changed in v0.5.22)** calls to rename (2 at once, then one every 2 h) and renames that go through (2 at once, then one a day; shared with the owner's renames on the account page, §13.6.4); per owner: report changes of all the owner's nodes, SSH certificates (§13.3.6) and **(v0.5.22)** SSH host certificates (1000 at once, then one a minute) and renames (120 at once, then one every 2 h); per address and network: enroll start (tiered, 02 §3.6) and **(round 9)** enroll poll (tiered: 20 at once from an address not seen lately, one more every 125 ms, up to 40 saved up; twice that for an IPv6 /56, four times for a /48 or an IPv4 /24; over it 429 with `Retry-After`, 02) (≤ 20 000 keys each, 03 §3.1); web: ceremony starts per address and network (≤ 50 000 keys), changes and asks per user (≤ 100 000 keys each; 02 §7.6); **(v0.5.19)** per user: names asked for on the account page (20 at once, then one every 5 min; ≤ 20 000 keys; §13.6.4); **(v0.5.22)** log lines (§13.9.2) and the pace of requests outside the node pool (≤ 50 000 keys; §13.8); LRU eviction | `master/coord/limits.go:21-135,318-419`, `master/web/web.go:84-112,192-196`, `master/cmd/master/listen.go:300-330` |
| Changed keys that nodes report | **New in v0.5.22.** Per reporting node, while there are any: the peers of its last report whose keys it says have changed, ≤ 16, and those the log names (§13.9.2). Forgotten when the node is deleted | `master/coord/keychanges.go:13-58` |
| Live node state | endpoints, public address, ports, observations, NAT, mapped, last seen, version, datapath, session token (`instance`), and **(round 9; v0.5.19)** whether the node's last report listed each of the sync capabilities `pq-resp-tag`, `pq-sealed-frames` and `pq-wg-port` (its peers' maps then carry the peer capability of the same name; after a restart a node is without them until its first report; 04 §5.5, 06). Changes wake waiting syncs once per 500 ms | `master/coord/coord.go:148-172,224-226` |
| Last report and last sent map per node | for syncs that name their report by hash and for not re-sending unchanged maps (03): of a map its digest, lease and peers, and the state of the store and the live state it was last found to be the current one for | `master/coord/coord.go:761-782`, `master/coord/limits.go:210-279` |
| Maps kept for changes | **New in v0.5.19.** For nodes that list `map-delta` only: the payload of the map the node's last request named and of the last one sent since, so ≤ 2 per node, and **≤ 64 MiB in all**. Without room, the maps of nodes that were sent nothing for 24 h go first; if that is not enough, the new one is not kept. A map that is not here costs bytes and nothing else: the node's next one goes out whole (03 §5.8.4) | `master/coord/mapdelta.go:16-144` |
| Problems raised (`UNHEALTHY`) | by kind; kept until restart (§13.6.1) | `master/coord/coord.go:247-282` |
| Mesh TLS certificate and key | one; re-issued at start | `master/coord/meshtls.go` |
| Connection pools | per listener (§13.8): pending, anonymous and node connections; per-network pending history (≤ 262,144 networks) and **(round 9)** per-allocation pending history (≤ 65,536 allocations); node addresses (≤ 16,384 kept, also saved to `node-addrs.json`); accept-rate buckets (≤ 16,384 keys) | `core/ratelimit/conn.go:183-214,638-641,767-770`, `core/ratelimit/history.go:11-47` |
| Journal cache | newest 2048 journal entries | `master/store/journal.go:334-357` |
| Journal budgets | **(round 9)** per user, three each (two before v0.5.22); what is left of the day's journal bytes; start full; ≤ 16,384 keys before filled-up ones are dropped (§13.3.6) | `master/store/budget.go:33-90` |

After a restart every rate limit is reset, every pending enrollment, touch approval and touch
window is forgotten (polls get 410), and live node state starts empty; only the pending pool's
node addresses come back from `node-addrs.json`. A coordinator holds back maps for nodes that already hold one (`known_version` ≠ 0) during its
first 5 s (`DefaultStartHold`, `master/coord/coord.go:216-219`, `master/coord/nodeapi.go:294-301`),
so that each gets one map built after the others have reported (03).

**Map versions across restarts:** the network-map version is
`store watch seq + live-state counter` (`master/coord/coord.go:794-809`; §13.3.1). The live-state
counter starts at the process start time in Unix milliseconds (`master/coord/coord.go:234-237`), and
the long poll answers whenever the current version differs from the version the node is up to date
with (`master/coord/nodeapi.go:333-347`), so nodes holding a pre-restart map get the current one at
once. A replacement coordinator MUST answer on any version difference and SHOULD keep versions
increasing across restarts. See 03 §5.5.

### 13.9.1 Memory (new in v0.5.22; informative)

- **The unit.** `master.service`, as `master install` writes it, has `MemoryMax=75%`: the server may use three
  quarters of the host's memory, and past that the kernel ends this service and not another one of the host's;
  systemd starts it again (`master/cmd/master/install.go:44-47`; the unit text is in 12 §12.6.3).
- **The runtime.** At the start `master serve` gives the Go runtime a soft limit of three quarters of the
  memory it may use: the smaller of the host's memory and its control group's limit (`hostmem.Total`,
  `core/hostmem/hostmem.go:14-44`), so nine sixteenths of the host's under the unit. It logs `memory limit`
  with `soft_mb`. If `GOMEMLIMIT` is set, that stands; where neither number can be read (not on Linux) there
  is no limit (`limitMemory`, `master/cmd/master/memory.go:13-33`). The soft limit has the collector run more
  often as it nears; it refuses nobody anything.
- What the server holds for callers is bounded by the limits of this section, of §13.8 and of 02 and 03, not
  by these two.

### 13.9.2 Log lines that are held back (new in v0.5.22; informative)

Some things last, or are said by whoever calls, so the log has them at a bounded rate. Each of these is logged at
once and then at most **once an hour for each thing it is about** (`limitWarn`, `master/coord/limits.go:130-132`):

| Line (level) | About | When |
|---|---|---|
| `a node reports peers whose keys are not the ones it first saw under their node ids, and has left them out; …` (Error; `node`, `peers`) | the reporting node | Its reports name such peers (`key_changes`, 03 §5) and the set differs from the one the log last named. A change within the hour is logged when the hour is over, if the node still reports it. `peers` holds only ids that are peers of the node, sorted, 16 at the most; others are left out without a word. When the node reports none any more, `a node no longer reports peers whose keys changed` (Info; `node`) follows at once, if there was a line to end (`master/coord/keychanges.go:60-117`) |
| `service certificates refused` (Warn; `node`, `owner`, `err`) | the node | One was refused by a bound of §13.3.7 with 429 (`master/coord/nodeapi.go:643-648`) |
| `a relay configuration is near the size a relay reads, or over it` (Warn), and past that size `a relay's configuration is larger than a relay reads: the relay keeps the one it has until this one is smaller` (Error) | the relay | 08 §4.7 (`master/coord/gzip.go:66-92`) |
| `a gate configuration is near the size a relay reads, or over it` (Warn) | the gate | 11 §2 (the same) |

**What the HTTP server itself reports (v0.6.0;** `core/serverlog/serverlog.go`**)**, failed TLS handshakes above all: the first
for a client (an IPv4 address or an IPv6 /64) is logged at once, as `TLS handshakes failed` with `client`, `count` and
`err`, and then one line a minute with the number since. Past 1024 clients at a time the rest share the line
`client=others`. Other messages are held to one a minute for each kind, told apart by their first three words, 64 kinds at
most. The gate uses the same code (11).

The lines about **refused calls of the pages' API** are held back per client address: 30 at once and then one
every 10 s, twice that per IPv6 /56, four times per IPv4 /24 or IPv6 /48; the next line that is written has the
number left out since the last one as `unlogged` (`master/web/web.go:76-79,106-112`).

---

## 13.10 Address and subnet allocation (normative in effect)

- **Tranche subnet** (`db.FreeSubnet4`, `master/db/db.go:1354-1390`): without `-subnet`, the first /16 inside
  the mesh IPv4 prefix (scanning upward from its base address in /16 steps) that overlaps no
  existing tranche's `subnet4`. Fails if the mesh prefix is smaller than /16. An explicit subnet
  must be a canonical IPv4 prefix inside `mesh_cidr` that overlaps no other tranche.
- **Node IPv4** (`coord.AllocIP4`, `master/coord/coord.go:520-595`): round robin over the tranche's host addresses, so that a deleted or demoted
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
     tranches) **and is not held** (below). None → `tranche "<t>" has no free addresses`.
  4. Store the chosen address as the tranche's `last_ip4` in the same transaction.

  **Held addresses (new in round 9; normative in effect; tests
  `master/coord/addrhold_test.go:126-226`).** An address a node was deleted from
  or moved away from is given to no other node for **24 h** (`coord.AddrHold` =
  `api.NetMapLeaseValid`, the longest a peer may go on using a map that still gives the address
  to the old node; peers may also hold flows, packet-filter rules or `known_hosts` lines for
  it). At allocation, a host address of the tranche is *held* until the latest of: the `until`
  of each entry naming it in any node's `held_ip4` (§13.2.8), and the `until` of each tombstone
  whose `held_ip4` lists it (§13.2.18); entries whose time has passed hold nothing. When every
  address that is not in use is held, the allocation is **refused, not served from them**:
  `tranche "<t>" has no free addresses: <n> given up in the last 24h0m0s are kept out of use
  (the first until <RFC 3339, UTC>); wait, or use a tranche with room`, where `<n>` counts the
  held addresses not in use and the time is the earliest at which one of them is free. An
  enrollment approval or a `node demote` into a tranche in that state fails (`node demote`
  with that text). A
  coordinator MUST NOT give a node an address another node held less than a map lease (24 h)
  ago. **(v0.6.0)** A restore moves the cursor on past addresses that nodes unknown to the backup may have been given
  (§13.3.4 step 5). (The round robin alone, at `2b5e305`, only made immediate reuse unlikely: a wrapped
  cursor or a small subnet handed the address out again.)

  Example: in `10.96.0.0/16`, nodes at `.0.1` and `.0.2` (cursor `.0.2`); `.0.2` is deleted; the
  next node gets `10.96.0.3`, not `.0.2` (`master/coord/limits_test.go:302-329`). Used at enrollment
  approval and by `node demote`. The relay tranche has no addresses.
- **IPv6**: not allocated in v0.6.0 (`mesh_ip6` stays empty; `subnet6` is never set).
- Exit nodes get no extra address: clients reach the internet through the exit's mesh IPv4 as a
  WireGuard peer (05 §12).

---

## 13.11 Host `.env` (normative for a drop-in coordinator host)

Source: `core/dotenv/dotenv.go`, `master/hostenv/hostenv.go`, `master/db/init.go:74-105`.

Path: `-env`, default `/etc/master/.env`. A missing file means all defaults. `master serve` refuses
to start on a `.env` that group or others may write, or that belongs to neither root nor the user it
runs as (§13.5 step 0). The live next network's `.env` holds `MASTER_KEK_FILE=/etc/master/kek` only
(mode 0640, group `master`; `deploy/next/install-master.sh:153-157`).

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

(`master/hostenv/hostenv.go:18-25`.) The `HYPERSPACE_*` names of v0.5.14 and earlier are not read: in a `.env`
carried over they are unknown variables. Unknown variables are reported (warning) and ignored. The values are read at startup only.
On each start, if the sunset differs from `hoststate.classical_auth_sunset`, the new value is
written (commit `host.env`), leaving an audit record of the change. These settings cannot be
changed through any host command or the web UI.

---

## 13.12 Docs vs code (v0.6.0)

- Note (v0.6.0): docs/spec.md and docs/operations.md were changed with the code. The operations document has what a
  restore ends and brings back, the room a backup needs, the two new audit-journal lines of `master status`, what to do about
  `store: corrupt data: journal: damaged at byte N`, a store that is broken after a full disk, and CAA records; the
  spec has the paces, the fields and the requests of a connection (§10 "Listeners"). They agree with the code.
- Note (v0.5.22): docs/spec.md was changed with the code and agrees with this chapter on `node demote` and
  `-force` (§0, §3c; §13.6.4), the table of routes (§0a; §13.8), the three journal budgets and the limits on SSH
  host certificates (§3 "Storage"; §13.3.6), the limits on renames (§3a; §13.6.4), the certificates on record
  (§10; §13.3.7), the server's memory (§10; §13.9.1), the limits of the listeners (§10; §13.8), the longest
  jail (§10; §13.2.10) and ACME certificates that have ended or not begun (§10 "midway"; §13.8; the spec says
  it of the gate, and the coordinator uses the same code). docs/operations.md has the same from the operator's
  side, with the log lines of §13.9.2 and the end of `master.service` by the kernel among its symptoms.
  Neither gives the texts of the answers (§13.3.7, §13.6.4), nor says that the pace of requests is twice as wide
  for an IPv6 /56 (§13.8).
- Note: docs/spec.md at `3724ec6` describes the coordinator as built: `master`, the four
  roles of §13.2.3, `master.<mesh_domain>`, administration by host commands with no step-up and
  no browser admin interface (§3, §5), `relay_domain`, `gate_domain` and `hardware_keys` as the
  only settings that change after init (§0; §13.1), the hardware-key rule and its migration
  (§3a "Key policy"; §13.2.4, §13.5), what a start accepts at the end of the log and the journal
  budget (§3 "Storage"; §13.3.3, §13.3.5, §13.3.6), and no PQ credential algorithm accepted yet
  (§3b). Its §5
  names what earlier plans had and the code has not: `user delete`, `group` commands,
  `tranche edit|delete`, `route test`, role changes (§13.6). `docs/deploy-next.md` describes the
  deployment.
- Note (v0.5.18): docs/spec.md was changed with the code and agrees with this chapter on the
  held names (§3a; §13.2.18a), the `relay_domain` rule ("A new one may not lie inside
  `webauthn_rp_id` …; one set before that rule stays", §0; §13.1), the limit on SSH
  certificates per owner (§3 "Storage"; §13.3.6), the strict `policy set` and the warning at
  start (§10; §13.6.6), and the map building per snapshot (§10; §13.9). Its §5 does not list
  `master fingerprint`, which docs/deploy-next.md names. docs/operations.md gained a procedure
  for a compromised master host (stop the instance, assume every key in the store and the KEK
  exposed, rebuild as a new network; the release keys are not on the host) and one for host
  operating-system updates; both are operator guidance and specify nothing of the binary.
- Note (v0.5.21): docs/spec.md §10 ("midway") and docs/relay.md were changed with the code and agree
  with this chapter: a certificate that lacks a name is refused and one that is already due is
  waited after (§13.8; the spec says it of the gate, and the coordinator uses the same code), and
  what a rotation of the ticket key stores (§13.2.13). docs/spec.md §3e says of `-acme-directory`,
  for the coordinator too, that plain `http` is taken "only on a loopback address"; the code takes
  the host name `localhost` as well (`core/acme/client.go:145-149`). No document mentions the bound
  on times given in days (§13.6.5).
- Note (v0.5.19): docs/spec.md was changed with the code and agrees with this chapter on node names
  that would answer for a record's short name, and on `dns set|add|remove` and `status` naming the
  nodes that do (§0; §13.2.8, §13.2.16, §13.6.1, §13.6.11); on the limit of 20 names, then one every
  5 minutes (§3a; §13.6.4); on `policy set FILE.json [-moved]`, what is refused, the exception for a
  rule the stored policy has, and the list of new nodes (§5, §10; §13.6.6); on the four releases kept
  and the deltas (§8, §10; §13.6.9); on what is kept from one commit to the next, and the 64 MiB of
  maps (§10; §13.9). docs/operations.md says the same from the operator's side, with the log line
  `release delta made`. Neither names the field `policy.node_names` (§13.2.14). No document
  mentions a change of the store's format, and there is none.
- Note: `master user add -role service` prints "enroll its nodes with a token"; there is no
  token enrollment at `3724ec6` (§13.6.2). docs/spec.md §3 says so too: enrollment tokens
  are "planned, not built, although `master user add -role service` already mentions them".
- Note: `master/identity` defines a role matrix (`Can`: network settings, admin management,
  release approval and recovery for superadmins; users, nodes, policy and edges for admins;
  a release-publishing capability for one service account) and the role-change quorum of
  §13.2.3; at `3724ec6` no code path calls `Can` or `CheckRoleChange`, so none of it is enforced.
  Only the hardware-key rule is, and since round 9 through `identity.NeedsHardwareKey` and
  `identity.Classify` (`master/auth/keyrule.go:39-41`, `master/auth/auth.go:499-502`; §13.2.4):
  `identity.SignInAllowed`, which `2b5e305` called at registration and sign-in, is no longer
  called by anything. docs/spec.md §3 lists the same rules as "Not
  wired yet".
- Note: docs/operations.md ("The first upgrade to a version with the `hardware_keys` setting")
  says of going back to the older binary that it "does not have the rule, so nothing is enforced
  while it runs" and that it drops "a key's kind from each key that signs in". That describes a
  binary from before `credential.kind` existed. The `master` of v0.6.0-next and of `2b5e305` has
  the field and keeps it, and applies its own form of the rule while it is given attestation
  roots (§13.2.4, §13.5 "Downgrade"); what it does drop is `hardware_keys`, `node.held_ip4` and
  `tombstone.held_ip4`.
- Note: docs/spec.md §3 ("Storage") says a commit past the journal budget "is refused (HTTP
  429)". The store returns an error (§13.3.6); 429 is how the web API (02) and, for service certificates and
  renames since v0.5.22, the node API (03 §8, §12.2) answer it. No budgeted commit comes from host commands.
- Note: docs/spec.md §3a says since v0.5.20 that nothing clears a flagged credential and that `master user reset-keys`
  removes it with the user's others, as the code has it. Its data model lists the credential status `retired`, which
  nothing sets (`core/model/model.go:128` defines it; §13.13).
- Note: docs/spec.md §3d says intermediates are "rotated automatically about 30 days before
  expiry"; v0.6.0 checks hourly and rotates when under 30 days remain
  (`master/ca/ca.go:70,465-472`; §13.9).
- Note: docs/spec.md §3 (data model) lists `last_seen` on the node. v0.6.0 stores what enrollment reported and keeps
  last-seen and the values of each sync in memory only (§13.2.8; `master/coord/coord.go:148-172`,
  `master/coord/enroll.go:668-682`). What is reported when, §5 has as the code does since v0.5.20.
- Note: docs/spec.md §3 ("Storage") describes the journal files and their retention (16 MiB
  files, the newest 16, younger than 30 days up to 64) as implemented (§13.3.3). It says backup
  = a sealed snapshot "plus the newest 64 MiB of the journal"; v0.6.0 includes whole files
  only (the current file always, then rotated files while the total stays ≤ 64 MiB; §13.3.4).
- Note: docs/spec.md §3g says "Only a Linux node can be an exit". `master node exit` refuses a
  node whose recorded OS is not `linux` and accepts one with no OS on record
  (`master/hostctl/commands.go:423-425`); the node's datapath, which must be the userspace one,
  is not checked by the coordinator (12 §12.8).

## 13.13 Open questions

- `credential.status = retired` and `flagged` have no clearing or retirement path in v0.6.0;
  a replacement may add one without affecting interop.
- Roles can't be changed after `user add` and users can't be deleted; whether the
  `master/identity` quorum rules (§13.2.3) will be wired to host commands, the web UI or both is
  not decided at `3724ec6`.
- **Answered in round 9** (it was open at `2b5e305`): what happens to existing keys when an
  operator gives the server attestation roots. Nothing by itself: the rule refuses only under
  `hardware_keys = enforce`, an upgrade records `warn` unless enforcing locks nobody out (§13.5),
  a superadmin's or admin's unattested key may be registered again to be recorded as a hardware
  key (§13.2.4), and turning the rule on is an explicit command that refuses to lock every
  superadmin out without `-force` (§13.6.10). The live next network passes both files
  (`deploy/next/install-master.sh:200`); what they hold and the network's `hardware_keys` are
  the operator's settings and not part of this contract.
- Still open: nothing re-classifies a stored key when the list of approved models changes. A
  key recorded as `hardware` stays one after its model is taken off the list, and a `passkey`
  of a model added later stays a `passkey` until it is registered again as another credential,
  which only a superadmin or admin can do (§13.2.4: for a `user` every key on file is
  excluded). `identity.Settings.AdminPasskeys` exists and nothing sets it.
- `scripts/release.sh` and `scripts/deploy-next.sh` take the version from `git describe --tags
  --always --dirty` (`scripts/release.sh:171`, `scripts/deploy-next.sh:89`). A build made at the
  tag reports **`v0.6.0`** (`master version` prints `master
  v0.6.0`); a build made from a later commit reports `v0.6.0-<n>-g<commit>`, and `-dirty`
  from a modified tree (which `scripts/deploy-next.sh build` refuses to build
  since round 9, and from v0.5.19 on builds only natively and when told to).
  Builds of the commits before the `v0.5.15` tag reported `v0.5.14-<n>-g<commit>`. The
  coordinator refuses or blanks malformed versions reported by nodes
  (02 §3.4, 03 §5.3) but otherwise enforces no format beyond what 10 describes. The version gates
  that still compare against `v0.5.8` (`-withhold-from-old-clients`, `master status`) see every
  build of the redesign as newer, release or not.
- `node delete` keeps the node's certificates revoked (§13.2.15), as docs/spec.md §10 ("Node
  certificates and re-admission") now says.
- The journal is not fsynced per commit; its durability rests on the log until the next
  snapshot. A replacement that keeps the audit trail elsewhere needs an equivalent guarantee
  (the audit trail is normative per spec §3), but the exact mechanism is not.
