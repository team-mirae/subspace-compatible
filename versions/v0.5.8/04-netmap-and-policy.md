<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 04 — Network maps, policy and enforcement

Release: **v0.5.8** (snapshot commit f90ed2f). Copyright (c) 2026, Mirae Research.

This document specifies:

- **Part A (coordinator):** the policy model and the exact algorithm by which the
  coordinator builds each node's `NetMap` — peer visibility, the downhill flow rule,
  pinholes and routes, owner scope, node restriction, `may_open`, `ports`, inbound rules
  (including the SSH port mapping), DNS records and search domains, endpoint candidates
  (including relay-observed mappings), revoked serials, quarantine, relays and tickets
  (per relay since v0.5.8), since v0.5.7 the mesh's address ranges, and since v0.5.8 what a
  reply-only peer entry carries, ML-KEM keys named by hash and the peers' session tokens.
- **Part B (wire):** the `NetMap` JSON schema.
- **Part C (client):** exactly how a client applies a map — which maps it accepts, how it
  completes ML-KEM keys named by hash (new in v0.5.8), what it
  applies instead when it fails closed (the closed map, changed in v0.5.7), the routes for
  the mesh ranges (new in v0.5.7), which WireGuard peers it configures, how it re-keys a peer
  that restarted (new in v0.5.8), which of a peer's
  endpoints it will use (new in v0.5.7), endpoint choice, the inbound packet filter (stateful
  semantics on both datapaths, destination check, revocation of established flows, what
  ICMP may pass, the userspace flow table carried across a daemon restart), the
  mesh DNS stub and OS DNS installation.

Transport, signing, versions and leases of maps are in [03-node-api.md](03-node-api.md) §5–§6.
WireGuard details are in [05-datapath.md](05-datapath.md); the PQ exchange in
[06-pq-psk.md](06-pq-psk.md); relay use, tickets and path selection in
[07-relay-protocol.md](07-relay-protocol.md).

Source citations are relative to the snapshot root. Conventions (JSON encodings, RFC 2119)
are as in 03 §1.

---

# Part A — Coordinator

## 1. Inputs

A map is built from one consistent read of the store plus a copy of the in-memory live
state of every node. Since v0.5.8 that read is decoded once per (store state, live-state
generation) into a shared *mesh view* that every map built meanwhile uses, instead of once
per map (`meshView`, `server/coord/mesh.go:17-123`; upstream finding P7); what a map
contains does not depend on this.

| Input | Content (store tables; see 13 for full schemas) |
|---|---|
| Tranches | `id, name, level (0–1000, 0 = most trusted), exposed, routable, gate, relay, subnet4, subnet6, last_ip4` |
| Users | `id, username, status (active \| suspended)` |
| Nodes | `id, owner_user_id, tranche_id, name, mesh_ip4, mesh_ip6, wg_pubkey, mlkem_static_pubkey, node_cert_serial, node_cert_not_after, prev_cert_serial, prev_cert_not_after, node_certs[], service_certs[], revoked_certs[], restrict_scope, key_expires_at, status (active \| disabled \| quarantined)` (`prev_cert_*` and `node_certs` new in v0.5.8, 13) |
| Groups | `id, name, members[] (user ids)` |
| Policy | one row: `rules[]` (§2) |
| Pinholes | `from_node_id \| from_tranche_id, to_node_id, ports[], expires_at` |
| Routes | `gate_node_id \| gate_tranche_id, target_node_id, target_port, status (active \| disabled), review_at` |
| Relays | `node_id, priority, endpoints[], serves[], status` |
| Live state | per node, from its last sync (03 §5.3): `endpoints, public, wg_port, pq_port, ssh_port, observed, mapped, nat, client_version`, and since v0.5.8 `instance` (the session token, §5.4) |
| Coordinator flag | `hyperspace serve -withhold-from-old-clients` (new in v0.5.8, default off; §5.2) |
| Deployment | `mesh_domain`, `mesh_cidr` (13 §13.1; fixed at `hyperspace init`). `mesh_cidr` enters maps since v0.5.7: as `mesh_ranges` (§3.1) and as a test on reported addresses (§6.1) |
| Now | coordinator clock, UTC |

`node_certs[]`, `service_certs[]` and `revoked_certs[]` are lists of `{serial (hex), not_after}`
(`core/model/model.go:360-371,394-397`); they feed `revoked_serials` only (§4).

`mesh_ip6` and `subnet6` are still never assigned by v0.5.8 (no code path sets them except
clearing `mesh_ip6` on tranche moves, `server/hostctl/commands.go:378`); every IPv6 field
below is therefore absent in practice but MUST be handled as specified if present.

*(Informative.)* Since v0.3.0 the coordinator hands out a tranche's IPv4 addresses round
robin from the last one handed out (`last_ip4`; on older tranches from the highest address
in use), so a deleted node's address — for which peers may still hold flows or rules — is not
reused until the subnet wraps (`server/coord/coord.go:446-489`). v0.2.1 reused the lowest
free address.

## 2. Policy model

### 2.1 Definitions (`core/policy/policy.go:144-156,186-191`)

- **Active(n)** ⇔ `n.status == "active"` ∧ `now < n.key_expires_at` ∧ the owner user exists
  ∧ `owner.status == "active"`. (Quarantined, disabled, owner-suspended, owner-missing and
  key-expired nodes are all *not active*.)
- **IsRelay(n)** ⇔ n's tranche exists and has `relay = true`. Relays are never mesh peers:
  no flow, pinhole or route involves them.

### 2.2 Rules (`core/policy/policy.go:31-103`)

Stored form (JSON, field names exact):

| JSON | Type | Meaning |
|---|---|---|
| `from` | string | subject: `"*"`, `"user:<user id>"`, `"group:<group id>"` |
| `to` | string | target: `"*"`, `"self"`, `"user:<id>"`, `"group:<id>"`, `"node:<id>"`, `"tranche:<id>"` |
| `ports` | []PortRange | non-empty; each `{proto: "tcp"\|"udp", from ≥ 1, to ≥ from}` |
| `ssh_as` | []string, omitempty | SSH principals (09); **since v0.5.8** each must be a POSIX login name (`validate.LoginName`), else the policy is refused (`core/policy/policy.go:77-81`) |
| `require_touch` | bool, omitempty | SSH touch requirement (09) |
| `ssh_forwarding` | bool, omitempty | **new in v0.3.0:** SSH certificates for this rule's `ssh_as` principals carry agent, X11 and port forwarding (09). Validation rejects `ssh_forwarding: true` without `ssh_as` (`core/policy/policy.go:74-76`). |

`ssh_forwarding` affects SSH certificate issuance only; it never enters map computation.

The default policy (created at init) is one rule: `{"from":"*","to":"self","ports":[{"proto":"tcp","from":1,"to":65535},{"proto":"udp","from":1,"to":65535}]}`
— every user reaches all of their own nodes on all ports (`core/policy/policy.go:54-60`).
Admins edit a *named* form (`user:alice`, `tcp/22`, `udp/53-54`, `tcp/*`, `*`, plus the
same `ssh_as`, `require_touch`, `ssh_forwarding` fields) that the coordinator resolves to ids
(`server/coord/policynames.go`; see 13). Rules are evaluated as a set: order does not matter,
grants are unioned.

**Subject match** `subjectMatches(ref, userID)` (`core/policy/policy.go:202-212`):
`"*"` → true; `"user:X"` → `X == userID`; `"group:G"` → the first group in the group list
with id `G` contains `userID`; anything else → false.

**Target match** `targetMatches(ref, src, dst)` (`core/policy/policy.go:214-230`):

| ref | true when |
|---|---|
| `*` | always |
| `self` | `dst.owner == src.owner` |
| `user:X` | `dst.owner == X` |
| `group:G` | `dst.owner` is a member of group G |
| `node:X` | `dst.id == X` |
| `tranche:X` | `dst.tranche_id == X` |
| other | false |

### 2.3 Port sets (`core/policy/ports.go`)

A *PortSet* maps protocol → sorted list of disjoint, non-adjacent inclusive ranges.

- `Add(r…)`: insert, sort by `from`, and merge any range whose `from ≤ previous.to + 1`
  (so adjacent ranges merge: `5-9` ∪ `10-11` = `5-11`; `1-65534` ∪ `65535` = `1-65535`).
- `Union(p, q)`, `Intersect(p, q)` (per protocol, pairwise `[max(from), min(to)]` when
  non-empty, then normalized), `Empty`, `Contains(proto, port)`.
- `Ranges()`: protocols in lexicographic order (`"tcp"` before `"udp"`), then ranges in
  ascending order. **An empty set yields no ranges** (Go nil slice).

Vectors (`core/policy/policy_test.go:236-252`): `{tcp 10, tcp 11, tcp 5-9, udp 53}` →
`[tcp 5-11, udp 53-53]`; that ∩ `{tcp 8-100}` → `[tcp 8-11]`.

### 2.4 Tranche ceiling (`core/policy/policy.go:232-284`)

`ceilingOpen(src, dst)`, with `S` = src's tranche, `D` = dst's tranche:

1. S or D missing → closed.
2. `S == D` and `S.gate` → closed (gate nodes never talk to each other).
3. `S.gate` (and `S ≠ D`) → closed, **whatever the levels** (**new in v0.5.8**, upstream
   finding #55): nothing opens out of a gate tranche but a route (§2.5).
4. `S == D` → open.
5. `S.level < D.level` → open (more trusted may open to less trusted).
6. otherwise → closed. This includes **two different tranches with equal level**, in both
   directions.

**Changed in v0.5.8:** up to v0.5.7 step 3 did not exist, so a gate tranche opened downhill
like any other: into a tranche given a higher level number than it, or a second gate tranche
with a higher number (with `* -> *`, every port there). With the usual layout, gate having the
highest level number, nothing changes (`TestGateOpensOnlyThroughRoutes`,
`core/policy/policy_test.go:111-161`).

### 2.5 Exceptions (`core/policy/policy.go:285-312`)

For a pair (src, dst), with `G` = src's tranche is a gate tranche:

- **pinhole ports** = ∪ `p.ports` over pinholes with ¬`G` ∧ `p.to_node_id == dst.id` ∧
  `now < p.expires_at` ∧ (`p.from_node_id == src.id` ∨
  (`p.from_tranche_id ≠ ""` ∧ `p.from_tranche_id == src.tranche_id`)).
- **route ports** = ∪ `{tcp r.target_port}` over routes with `G` ∧ `r.target_node_id == dst.id` ∧
  `r.status == "active"` ∧ `now < r.review_at` ∧ (`r.gate_node_id == src.id` ∨
  (`r.gate_tranche_id ≠ ""` ∧ `r.gate_tranche_id == src.tranche_id`)). Routes are always
  TCP.

The two `G` conditions are **new in v0.5.8**: a pinhole whose source is in a gate tranche
counts for nothing (the store also refuses to create one, 13), and a route counts only while
its gate node is in a gate tranche (the store refuses to move it out, and a route's target
into a non-routable tranche, 13). Up to v0.5.7 neither condition was tested.

`now` is the time the map is built. A pinhole's `expires_at`, a route's `review_at` and a
node's `key_expires_at` (§2.1) therefore change grants without any commit. Since v0.5.6
the coordinator raises the map version at each such instant, so the nodes concerned get a
map built after it (03 §5.5); up to v0.5.5 they kept their last map until something else
changed the version. Since v0.5.7 a new version by itself no longer brings a node a map
(03 §5.9): the node is sent one when the version changes its map, which is the case for
every node whose peers, rules or records the expiry changes.

### 2.6 Owner scope and restriction

- **ownerScope(src, dst)** = ∪ `rule.ports` over rules with
  `subjectMatches(rule.from, src.owner)` ∧ `targetMatches(rule.to, src, dst)`
  (`core/policy/policy.go:313-322`).
- **restricted(src, dst)** ⇔ `src.restrict_scope ≠ ""` ∧ no comma-separated, whitespace-trimmed
  element `t` of it with `t ≠ "*"` satisfies `targetMatches(t, src, dst)`
  (`core/policy/policy.go:324-338`, `model.RestrictScopeTargets`,
  `core/model/model.go:509-522`). It can only narrow. Only the empty string is "unrestricted":
  a scope of `" "`, `","`, `"*"`, `"tranche:"` or any other text that names nothing usable
  restricts the node to nothing (`core/policy/policy_test.go:194-204`).
  **Changed in v0.5.8:** up to v0.5.7 an element `*` matched every destination, so `"*"`
  lifted the restriction. v0.5.8 validates the stored form (`self`, `user:<id>`,
  `group:<id>`, `node:<id>`, `tranche:<id>`; `core/model/model.go:500-505`) and adds
  `hyperspace node restrict` to set it by name (13).

### 2.7 Grants — the single source of truth

`Grants(src, dst)` = the set of ports src may **open new connections** to on dst
(`core/policy/policy.go:340-358`):

```
if src.id == dst.id or !Active(src) or !Active(dst) or IsRelay(src) or IsRelay(dst)
   or restricted(src, dst):
    return ∅
pin, route := exceptions(src, dst)
owner := ownerScope(src, dst) ∪ route          # a route is its own owner grant
if ceilingOpen(src, dst): return owner
return owner ∩ (pin ∪ route)                    # exceptions lift the ceiling only for their ports
```

A coordinator MUST compute exactly this set. Consequences: a pinhole never grants
anything by itself (owner scope must also cover the port); a route grants its TCP port
even when no rule covers it; nothing lifts restriction or inactivity.

`Check(src, dst, proto, port)` (`core/policy/policy.go:360-394`) is the explanatory
single-port form used by `hyperspace policy test` (informative): it returns the first
failing step of `inactive → relay → ceiling → owner-scope → restriction`, else
`allowed`. Its allow/deny result equals `Grants(src,dst).Contains(proto, port)`. Since
v0.5.8 a gate source denied by step 3 of §2.4 explains itself as "routes are the only way
out of gate tranche …".

### 2.8 SSH port mapping (`server/coord/netmap.go:401-410`)

SSH is authorized as `tcp/22` wherever the target's managed sshd actually listens. With
`port` = the target node's live `ssh_port`:

```
withSSHPort(g, port) = g                       if port == 0 or port == 22 or !g.Contains(tcp, 22)
                     = g ∪ {tcp port..port}     otherwise
```

It is applied after `Grants`, to both directions of every pair (§5 step 2). If the target
has not synced since the coordinator started, its `ssh_port` is unknown (0) and no
mapping happens.

## 3. Map header and `self` (`server/coord/netmap.go:121-159`)

For the requesting node `self` at version `V` (03 §5.5):

1. If `self` does not exist → error (sync answers 500). If self's tranche is the relay
   tranche → error ("relays are not mesh peers…"; sync already answered 403 before).
2. `version = V`; `issued = now` (UTC); `lease_expires = now + 24 h`
   (`api.NetMapLeaseValid`, `core/api/api.go:49`); `mesh_domain = mesh_domain`.
3. `self = {node_id, name, fqdn = <name>.<tranche name>.<mesh_domain>, tranche = tranche
   name, tranche_level, exposed, owner = owner's username, mesh_ip4, mesh_ip6, prefix4 =
   tranche subnet4, key_expires_at, public_addr = self's live public address (absent if no
   live state)}`.
4. `peers = []`, `inbound = []`, `dns = [{name: self.fqdn, addr: self.mesh_ip4}]`,
   `search_domains = []` (always arrays, never `null`). Zone set
   `Z = {<self tranche>.<mesh_domain>}`.
5. **New in v0.5.7:** `mesh_ranges` = the deployment's `mesh_cidr` (§3.1).

**`issued` monotonicity.** Clients since v0.3.0 ignore a map whose `issued` is earlier than the
map they currently hold (§10). A coordinator MUST therefore never issue a node a map with an
`issued` earlier than one it issued that node before; v0.5.8 uses the wall clock (`now`), so
the coordinator's clock MUST NOT step backwards (see the interop note in §10). The rule
carries more weight since v0.5.7: the coordinator now sends a node maps whose `version` is
the one the node already holds (a lease refresh, 03 §5.9), and such a map is told from a
replay only by its later `issued`.

### 3.1 Mesh ranges (new in v0.5.7; `core/api/api.go:295-300`, `server/coord/netmap.go:141`)

`mesh_ranges` tells a node which addresses belong to the mesh, whether or not the node has
a peer for them. The client routes these ranges to the mesh interface for as long as its
tunnel is up, so that a packet to a mesh address it has no peer for is dropped in the tunnel
instead of leaving by another route of the host (§11.1; 05 §5.4), and it never uses an
address inside them as a peer's WireGuard endpoint (§12.5). **Since v0.5.8** the ranges also
bound every other address a map names: a v0.5.8 client ignores `self.mesh_ip4` and any
peer's `mesh_ip4`/`mesh_ip6` that lies outside the ranges it accepted (§11.1), so a map
without usable `mesh_ranges` configures no address and no peer at all.

- **Form:** a JSON array of prefix strings in the encoding of 03 §1, for example
  `"mesh_ranges":["10.96.0.0/12"]` or `"mesh_ranges":["10.96.0.0/12","fd7a:5ab::/48"]`. The
  field has `omitempty`: an empty list is not sent. In the payload as upstream encodes it,
  the key stands after `relays` and before `tickets`.
- **Value:** the deployment's `mesh_cidr`, unchanged and in its configured order (13 §13.1):
  exactly one IPv4 prefix and at most one IPv6 prefix, each canonical and with a private
  address (RFC 1918 or ULA), none overlapping `100.64.0.0/10`. `mesh_cidr` cannot change
  after `hyperspace init` (`server/db/db.go:293-303`), so every map of a deployment carries
  the same value. It covers every address the coordinator assigns: a tranche's `subnet4`
  and `subnet6` must lie inside `mesh_cidr` (`server/db/db.go:799-804`).
- **Every map carries it.** It is set with the map header, before the quarantine test of
  §4, so the map of a node that is not active has it too (§7.3). It does not depend on the
  node, its tranche or its grants.

A coordinator MUST send `mesh_ranges` in every map, and it MUST list there nothing but the
mesh's own address space: a client sends everything inside these ranges into its tunnel. So
that a v0.5.8 client accepts an entry (§11.1), each prefix MUST be canonical (no host bits
set), MUST lie wholly inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`
(first address to last), MUST have a prefix length of at least 8, and there MUST be at most
8 entries; for a v0.5.7 client only the base address had to be private. A client drops an
entry that fails this, alone and without an error, and keeps at most the first 8 that pass.
The deployment's addresses (every `self.mesh_ip4` and peer address) MUST lie inside an entry
that passes, or a v0.5.8 client ignores them.

**Interop note (ranges upstream sends but its client drops):** the coordinator applies the
`mesh_cidr` rules of 13 §13.1 (`validate.MeshCIDR`, `core/validate/validate.go:177-207`,
unchanged in v0.5.8), not the client's test, and the two differ. `10.0.0.0/7` and
`fc00::/7` are canonical prefixes with a private base address and pass `hyperspace init`;
the client drops both because they are wider than a /8. The coordinator still tests only the
base address for being private, so `192.168.0.0/13` passes `hyperspace init` although most
of it is public address space; a v0.5.7 client accepts it too, a v0.5.8 client drops it.
Toward a v0.5.8 client a deployment whose `mesh_cidr` it drops entirely is a mesh with no
address and no peers (above); toward a v0.5.7 client it is one without `mesh_ranges`.

**Interop note (mixed versions):** a coordinator up to v0.5.6 sends no `mesh_ranges`. A
v0.5.7 client then routes no ranges and has no mesh test for endpoints (§12.5); the routes
to its peers still stay until its tunnel goes down (05 §5.4). **A v0.5.8 client sets no mesh
address and configures no peer from such a map** (§11.1): it needs a coordinator of v0.5.7
or later. A client up to v0.5.6 ignores the field (unknown JSON fields are ignored, 03 §1).

Vector (`TestSyncDropsUnusableEndpoints`, `server/coord/limits_test.go:631-660`): with
`mesh_cidr = ["10.96.0.0/12"]`, the map of any node has
`"mesh_ranges":["10.96.0.0/12"]`.

## 4. Revoked serials and quarantine (`server/coord/netmap.go:153-159,412-449`)

1. `revoked_serials` = the sorted (ascending, as strings), de-duplicated union of the
   serials of these certificates, each only while `now < not_after`:
   - for **every node in the store that is not Active** (including relays, and including
     `self` if self is not active): every certificate of the node on record
     (`Node.LiveCerts`, `core/model/model.go:425-448`): its current node certificate
     (`node_cert_serial`; with `node_cert_not_after`, or `now` + the longest node
     certificate lifetime when that is unknown), the previous one (`prev_cert_serial`,
     new in v0.5.8), every entry of `node_certs` (every node certificate issued to it, new in
     v0.5.8, 01) and every entry of `service_certs`;
   - for **every node** (active or not): every entry of its `revoked_certs`. These are
     certificates retired before expiry because the node's owner, tranche or (since v0.5.8)
     name changed (`node transfer`, `node demote`, `node rename`, or a renewal into a new
     identity; `RetireCerts`, `core/model/model.go:450-464`, `server/coord/renew.go:380`);
     since v0.5.8 that retires every live certificate of `LiveCerts`, superseded node
     certificates included (upstream finding #49);
   - since v0.4.0, every entry of the `retiredcerts` table: the
     certificates of deleted nodes (01 §7; 13 §13.2.15; `server/coord/netmap.go:444-446`).

   **Changed in v0.5.8:** up to v0.5.7 an inactive node contributed its current node
   certificate whatever its expiry and its service certificates, and nothing else; a
   certificate it had been issued before its current one was not listed.

   Omitted when empty. Serials are lowercase hex without leading zeros (Go
   `big.Int.Text(16)` of the certificate serial). The same list, computed once per mesh view
   (§1), is sent to relays (`RelaySyncResponse.revoked_serials`, 08) and zeropoint
   (`GateConfig.revoked_serials`, 11) (`server/coord/gate.go:148`, `server/coord/relay.go:169`).
2. If **self is not Active** (quarantined, disabled, owner suspended, keys expired):
   set `quarantined = true` and return the map now: no peers, no inbound rules, DNS with
   only the self record, empty search domains, no relays, no tickets (neither `tickets` nor
   `relay_tickets`). `dns_upstreams` and, since v0.5.7, `mesh_ranges` are set as in any
   other map (§7.3).

v0.2.1 listed only the `node_cert_serial` of inactive nodes. Service certificates were not
recorded by the coordinator before v0.3.0, so certificates issued by a v0.2.x coordinator
are never listed.

## 5. Peers, inbound rules and DNS (`server/coord/netmap.go:160-225`)

Iterate over all nodes **sorted by node id** (byte-wise string order), skipping self and
relay-tranche nodes. For each `other`:

1. `out = Grants(self, other)`, `in = Grants(other, self)`.
2. `out = withSSHPort(out, other.ssh_port)`, `in = withSSHPort(in, self.ssh_port)`
   (live ssh ports; 0 if unknown).
3. If `out` and `in` are both empty: **skip** — the node is invisible (no key, address,
   name or endpoint is disclosed). (Since v0.5.8 the code tests this before step 2; since
   `withSSHPort` never makes an empty set non-empty, the order changes nothing.)
4. Append a peer. Which fields it carries depends on `may_open` and on whether the entry is
   **bare** (new in v0.5.8, §5.2):

   | Field | Value | Full entry | Bare entry |
   |---|---|---|---|
   | `node_id` | other's | yes | yes |
   | `wg_pubkey` | other's WireGuard key (32 bytes) | yes | yes |
   | `mlkem_static_pubkey` | other's ML-KEM-768 encapsulation key (1184 bytes), **or** instead (since v0.5.8) `mlkem_static_sha256` = its SHA-256 (§5.3) | yes | yes |
   | `mesh_ip4`, `mesh_ip6` | other's addresses | yes | yes |
   | `may_open` | `!out.Empty()` | yes | yes (`false`) |
   | `name` | other's | yes | `""` |
   | `fqdn` | `<other name>.<other tranche name>.<mesh_domain>` | yes | `""` |
   | `tranche` | other's tranche name | yes | `""` |
   | `ports` | `out.Ranges()` (absent when `may_open` is false) | yes | absent |
   | `endpoints` | `candidates(other)` (§6) | if other has live state | absent |
   | `pq_port`, `ssh_port`, `client_version` | other's live values | if other has live state (else 0 / absent / absent) | 0 / absent / absent |
   | `instance` | other's session token (§5.4) | only if `may_open` and other has live state | absent |

   The `name`, `fqdn` and `tranche` keys have no `omitempty` and are present as `""` in a bare
   entry; `pq_port` is present as `0`.

   `client_version` is what the peer reported on its last sync after sanitizing: since
   v0.3.0 a value that is not 1–64 characters of (case-insensitively) `a-z 0-9 . - + _` is
   stored as empty and therefore omitted (`cleanVersion`, `server/coord/enroll.go:109-116`,
   `server/coord/nodeapi.go:374`).

   A peer with `may_open = false` is a **reply-only** peer: it is configured so that
   replies to connections *it* opens can flow, but self may not open anything to it.
5. If `in` is non-empty, append an inbound rule
   `{peer: other.id, sources: [other.mesh_ip4/32] (+ [other.mesh_ip6/128] if valid), ports: in.Ranges()}`.
6. If `may_open`: append the DNS record `{name: peer.fqdn, addr: other.mesh_ip4}` and add
   `<other tranche>.<mesh_domain>` to `Z`. Reply-only peers get **no** DNS record (a node
   cannot resolve names it may not reach). Peer records are IPv4 only.

Then the operator-defined records (§5.1) are appended, and `search_domains` = `Z` sorted
ascending.

### 5.1 Operator-defined records (new in v0.5.0; `server/coord/netmap.go:226-228,507-579`)

The coordinator's `dnsrecord` table (13 §13.2.16) holds extra names, each with node targets
and/or literal addresses and an optional tranche list. A name is either under the mesh
domain or, **new in v0.5.1**, any name outside it (an *override*, below). For each record in name order, a
non-quarantined node `self` receives it only if all of these hold, which keeps the
split-horizon rule of §5:

1. the record's tranche list is empty or contains `self`'s tranche;
2. if the name lies under a tranche zone `<t>.<mesh_domain>` (nearest enclosing), that zone
   is in `Z` (`self` sees it);
3. if the name lies under a node's FQDN (nearest enclosing), `self` is that node or may
   open it.

Its answers are, in order: for each node target that is `self` or a node `self` may open
and that is active, the node's `mesh_ip4` (and `mesh_ip6` if valid); then every literal
address. Each answer becomes one `DNSRecord {name, addr}` (literal IPv6 addresses give
AAAA answers). A record with no answers left is omitted. If any record under the mesh
domain that `self` receives lies outside every tranche zone (directly under the mesh
domain), `mesh_domain` itself is added to `Z`, so short names work.

**Overrides of outside names (new in v0.5.1).** A record whose name is not under
`mesh_domain` is selected and answered by the same code. It lies under no tranche zone and
under no node's FQDN, so rules 2 and 3 never apply: only the record's tranche list (rule 1)
limits which nodes receive it, and a record without one goes to every non-quarantined node.
Its answers are computed as above (node targets `self` may open, then the literal
addresses). It never adds `mesh_domain` to `Z` (`server/coord/netmap.go:574`). Since v0.5.1
a literal address of any record may be `0.0.0.0` or `::` (13 §13.2.16), which the map
carries like any other address; on an override that is how a name is blocked (§14.1).
Clients before v0.5.1 receive these records too and ignore them (§14.1).

A coordinator MUST NOT send a node a record, or a node-target answer, that rules 1–3 and
the reachability check exclude: the record name or address would reveal a node the
receiver may not reach.

Ordering guarantees: `peers` and `inbound` follow node-id order; `dns` is the self record
followed by may-open peers in node-id order, then operator-defined records in name order; `search_domains`, `revoked_serials` sorted.
A coordinator SHOULD produce the same orders (clients do not depend on them, but they make
maps reproducible).

### 5.2 Reply-only entries: bare or full (new in v0.5.8; `server/coord/netmap.go:143-149,175-208`)

A reply-only peer needs, to answer, only the peer's keys and mesh addresses: the peer's own
handshake brings its address, and a relay covers two nodes that are both behind NAT. Its
name, tranche, addresses, ports and client version would tell an edge or gate host where the
core machines of its users are, what they are called and what they run, kept current as they
roam (upstream finding #37). v0.5.8 therefore sends some reply-only peers as **bare**
entries (the table of §5 step 4):

```
selfToken := self has live state and its stored instance ≠ ""
otherToken := other has live state and its stored instance ≠ ""
bare := withhold_from_old_clients or (selfToken and otherToken)
entry is full  if may_open or not bare
entry is bare  otherwise   (may_open false and bare)
```

- **Both nodes send a session token** (`SyncRequest.instance`, 03; both are v0.5.8 or
  later): the reply-only entry is bare.
- **Either node sends none** (a client up to v0.5.7, a node that has not synced since the
  coordinator started, a token the coordinator discarded as malformed, §5.4): the entry is the
  full entry v0.5.7 sent — `name`, `fqdn`, `tranche`, `endpoints`, `pq_port`, `ssh_port`,
  `client_version` — still with `may_open: false`, no `ports`, no DNS record (step 6) and no
  `instance`. The reason, in upstream's words: "a node without the peer's address can't start
  the key exchange after it starts over, and it is the token that has the peer start it. A
  client before v0.5.8 neither sends one nor acts on one, and one that holds the lower key
  keeps an exchange of its own waiting that it can send nowhere, and answers no other while it
  waits: such a pair had no tunnel for minutes."
- **`hyperspace serve -withhold-from-old-clients`** (default off; `server/coord/coord.go:48-53`,
  `server/cmd/hyperspace/main.go:263,282-285`): every reply-only entry is bare, for every pair.
  Without it the coordinator logs at start that clients older than v0.5.8 are told the names
  and addresses of the peers they may only answer. Upstream's guidance: turn it on once every
  node runs v0.5.8 or later. Until then a node can pose as an old client by leaving its token
  out and is told the full entries, so finding #37 is closed only with the flag set; and with
  it set while v0.5.7 nodes remain, a v0.5.7 node below another can be without a tunnel to it
  for minutes after either restarts.

`selfToken` is self's and `otherToken` the peer's state as stored at build time, so an entry
changes from full to bare (and the receiving node is sent a new map) as soon as the second of
the two nodes reports a token, and back when either reports none.

Inbound rules (step 5) and tickets (§7.2) are the same for a bare and a full entry. Peer
entries that may open (`may_open: true`) are always full.

What a client does with a bare entry: §12.1 (no candidates, so its WireGuard endpoint is the
relay path until the peer's handshake arrives; no tranche, so any relay may carry it; no
version, so the oldest wire forms are used with it).

Vector (`TestReplyOnlyPeers`, `TestReplyOnlyPeersAndOldClients`,
`server/coord/relay_test.go:654-798`): `mac`, `old` in `core`; `web`, `kiosk` in `edge`; default
policy, so every `edge` node sees every `core` node as reply-only. `mac` and `web` report
`client_version: "v0.5.8"` and a token; `old` and `kiosk` report `"v0.5.7"` and none.

| Map of | Entry of | Without the flag | With the flag |
|---|---|---|---|
| web (token) | mac (token) | bare | bare |
| web (token) | old (none) | full, `client_version: "v0.5.7"`, no `ports`, no `instance` | bare |
| kiosk (none) | mac (token) | full, `client_version: "v0.5.8"`, no `ports`, no `instance` | bare |
| kiosk (none) | old (none) | full | bare |

After `kiosk` reports `"v0.5.8"` and a token, its entry for `mac` is bare at once and its entry
for `old` stays full. In no case does an `edge` map hold a DNS record for `mac` or `old`. In the
bare entry the JSON of `web`'s map mentions neither `mac`'s name, tranche, address nor token;
when `mac` roams, `web` is sent no map (its sync ends 204).

### 5.3 ML-KEM keys by hash (new in v0.5.8; `server/coord/netmap.go:53-71`, `server/coord/nodeapi.go:177,262-352`, `core/api/api.go:158-231,470-482`)

An ML-KEM-768 key is 1184 bytes, most of a peer's entry and about two thirds of a map, and a
node's key never changes for its node id (a node that re-enrolls is another node id). A
client that lists the capability `kem-hash` (`SyncRequest.caps`, 03) may be sent, in place of
`mlkem_static_pubkey`, the key's hash:

- **`mlkem_static_sha256`** = SHA-256 over the raw 1184 key bytes (the decoded key, not its
  base64), 32 bytes, encoded like any `[]byte` (standard base64 with padding, 44 characters)
  (`api.KEMHash`, `core/api/api.go:206-211`). An entry carries exactly one of the two fields.
- **When the hash is sent** (`fillKEM` with the `byHash` test, `server/coord/nodeapi.go:328-335`):
  for a peer whose key the node was sent in the map the coordinator last sent it, while the
  request lists `kem-hash`, its `need_kem` is not set, and the node holds that map (its
  `known_version` is that map's version). The coordinator remembers per node the set of peer
  ids of the map it last sent; a peer new to the node is sent in full. A coordinator that
  restarted remembers nothing and sends every key in full.
- **Always in full:** to a client that does not list `kem-hash` (every client up to v0.5.7),
  to a request with `need_kem: true`, after a coordinator restart, and in every map built by
  `BuildNetMap` outside the node API (`server/coord/netmap.go:37-51`).
- **A map sent with hashes to a client that then asks without `kem-hash`** (a daemon put back
  to a build before v0.5.8 that starts from the stored map) is treated as not held: the node
  is sent a map with every key, also when nothing else changed
  (`server/coord/nodeapi.go:269-275`).

The client (`KEMKeys`, `client/control/control.go:325-379`; `takeMap`, `client/daemon/sync.go:312-354`):

1. keeps the keys of its current peers by node id, also in its state file next to the stored
   map (`kem_keys`, `client/state/state.go:57-63`), because the stored signed map may name
   keys by hash;
2. after verifying a map and checking `issued` (§10), for every peer that carries
   `mlkem_static_sha256` and no `mlkem_static_pubkey`, uses the kept key for that node id if
   SHA-256 of it equals the hash (`NetMap.ResolveKEM`, `core/api/api.go:213-231`);
3. if any peer is left without a key, neither applies nor stores the map, keeps the map it
   holds, and syncs again at once with `need_kem: true` and the `known_version` of the map it
   actually holds; the coordinator then answers with every key. If a map is still missing
   keys after a request with `need_kem`, the client records the error ("names … ML-KEM keys by
   a hash this node holds no key for, also when asked for the keys") and backs off;
4. once a map is complete, replaces its kept keys with exactly those of the map's peers (keys
   of nodes that are no longer peers are forgotten) and stores them with the map.

At start, a stored map that names a key by hash not stored beside it is applied in its closed
form (§10.2) and the first sync sends `known_version: 0` (`applyStored`,
`client/daemon/daemon.go:551-582`).

A client MUST NOT list `kem-hash` unless it can do 2 and 3. A client that does not list it
is always sent keys in full. The map digest the coordinator uses to decide whether a node's
map changed (03 §5.9) is taken over the map with every key named by hash, so it does not
depend on which form the node is sent.

Vector (`TestMLKEMKeysByHash`, `server/coord/synccaps_test.go:50-204`; `TestResolveKEM`,
`server/coord/synccaps_test.go:207-224`).

### 5.4 Session tokens and restarted peers (new in v0.5.8; `server/coord/netmap.go:199-207`, `server/coord/enroll.go:118-125`)

Each daemon session sends a random token, `SyncRequest.instance` (03): the v0.5.8 client
makes 8 random bytes, lowercase hex (16 characters), new each time the tunnel comes up
(`client/daemon/daemon.go:530-538`). The coordinator keeps it if it is 1–32 bytes of `a-z`
and `0-9`, else stores `""` (`cleanInstance`); a change of the stored token is a change of the
node's live state (03 §5.3).

The coordinator puts a peer's token into `Peer.instance` **only for a peer `self` may open
connections to** (`may_open: true`) and that has live state. A node that started over holds
no PQ PSK and no WireGuard session; toward peers it may only answer it has no address to start
a new exchange from (a bare entry has none). The peers that may open connections to it have
one, and the token tells them to start: what the receiving client does is in §12.6. A restart
of a node is therefore a change of the maps of the nodes that may open to it, and of no other
map (`TestPeerInstanceTellsOfARestart`, `server/coord/relay_test.go:868-917`).

## 6. Endpoint candidates

Limits (`server/coord/netmap.go:22-29`): reported endpoints per node **16**; observed
addresses per peer **8**, of which at most **2** from any one observer; candidates per peer
**24**; observations accepted per sync **64**; relay-observed mappings per node **8**
(`server/coord/nodeapi.go:380-403`).

### 6.1 Live-state inputs (`server/coord/nodeapi.go:371-405`)

From the peer's own sync (03 §5.3), each list deduplicated and, except `observed` since
v0.5.2, kept in the node's order:

- `endpoints`: IPv4-mapped addresses unmapped, then kept only if *usable* (below); at
  most 16. (v0.2.1 kept any valid address, including loopback, link-local and port 0.)
- `observed`: `{peer, addr}` pairs with `addr` unmapped and usable, `peer` non-empty and not
  the reporting node; at most 64 (the first 64 in the node's order). **New in v0.5.2:** stored
  sorted by `peer`, then address and port (`server/coord/nodeapi.go:396-398`), so reporting
  the same observations in another order changes nothing: no new map version (03 §5.3) and
  the same candidates (§6.2).
- `mapped`: usable addresses (not unmapped); at most 8. `nat` ∈ {`""`, `"none"`,
  `"endpoint-independent"`, `"symmetric"`, `"unknown"`}, anything else stored as `""`.
- `public`: the source address of the sync request (unmapped), and `wg_port`. It is not
  put to the *usable* test.

**Usable** (`usableAddr`, `server/coord/nodeapi.go:407-415`; **changed in v0.5.7**, unchanged in v0.5.8): an
address-and-port is usable when all of these hold:

1. it is valid and its port is not 0;
2. the address has no IPv6 zone (**new in v0.5.7**; `fe80::1%en0`, `2001:db8::1%eth0`);
3. the address is not unspecified, multicast, loopback or link-local unicast;
4. the address is inside none of the deployment's `mesh_cidr` prefixes (**new in v0.5.7**):
   a mesh address is reached through the tunnel and cannot carry it.

An address that is not usable is dropped from the report without an error; the rest of the
sync is processed as usual. A coordinator MUST drop a reported address that has a zone or
lies inside the mesh's own ranges, so that it never hands one out as a candidate (§6.3
steps 1, 2 and 4); it MAY be stricter than upstream, which misses the case noted below. Up to
v0.5.6 only tests 1 and 3 existed. **Interop note:** a zoned address
therefore reached the maps of a node's peers, and on a kernel-datapath node up to v0.5.6 one
such endpoint made the whole peer update of that map fail, the removals of peers that had
left included (upstream finding #30; 05 §5.7). Clients since v0.5.7 no longer depend on the
coordinator for this: they apply the same tests themselves to every map (§12.5).

**Interop note (what still passes):** `mapped` is tested as reported, without unmapping, and
an IPv4-mapped IPv6 address is inside no IPv4 prefix: `[::ffff:10.97.0.3]:41820` in `mapped`
passes test 4 for `mesh_cidr = 10.96.0.0/12`. And the `public` address is not tested at all,
so step 3 of §6.3 offers whatever address a node's syncs come from: a loopback address when
the node runs on the coordinator's host (as in upstream's tests,
`server/coord/limits_test.go:654-658`), a mesh address when its connection to the
coordinator arrives from one. A client MUST NOT assume that every candidate in a map is
usable; clients since v0.5.7 filter (§12.5), clients up to v0.5.6 do not.

Vector (`TestSyncDropsUnusableEndpoints`, `server/coord/limits_test.go:631-660`,
`mesh_cidr = 10.96.0.0/12`): a node reports `endpoints`
`["[2001:db8::1%eth0]:51820", "[fe80::1%en0]:51820", "10.97.0.9:51820", "[::1]:51820", "192.168.1.10:51820"]`;
only `192.168.1.10:51820` is stored.

A change of a node's `mapped` list, or of its **effective** mapped candidates (§6.3 step 2),
bumps the map version like any other live-state change (`sameForMaps`, `updateState`,
`server/coord/coord.go:493-530`). **Changed in v0.5.8:** `mapped` now counts whatever `nat`
says, because a peer's observation may confirm a mapped address (§6.2); up to v0.5.7 a
`mapped`/`nat` change that left the effective candidates alone did not count. A change of
`instance` (§5.4) counts too (new in v0.5.8). Since v0.5.6 a change bumps the version only for an active node and
within the limit on a node's changes; beyond it the change is held until a later sync of
that node, and the candidates of this section are built from the state stored before it
(03 §5.3 step 5). An address dropped as not usable never was part of the stored state, so
reporting one, or ceasing to, is no change.

### 6.2 Observed index (`server/coord/netmap.go:276-352`)

Built once per mesh view (§1) from all nodes' live state. Since v0.3.0 each observer contributes at
most 2 addresses per peer and the 8 slots are filled **round robin across observers**, so
one node cannot fill a peer's slots with addresses of its choosing; since v0.5.6 an
observation counts only at an address the observed node vouches for, and **since v0.5.8**
only at an address *and port* it reported itself (`confirms`, below):

```
per := {}                                  # peer id -> one address list per observer, in observer order
for observer o in live-state node ids, sorted ascending:
    skip unless o exists in the store, Active(o), !IsRelay(o)
    mine := {}                             # peer id -> []AddrPort (≤ 2)
    for ob in o.observed (in stored order: sorted by peer, then address and port, since v0.5.2;
                          before, in o's reported order):
        p := node ob.peer; skip if p doesn't exist or p == o
        skip if ob.addr already in mine[p] or len(mine[p]) >= 2
        skip unless p has live state and confirms(p, ob.addr)  # since v0.5.8, below (v0.5.6–v0.5.7: knownAt)
        skip if Grants(o, p) and Grants(p, o) are both empty   # can't plant candidates for strangers
        append ob.addr to mine[p]
    for each p with a non-empty mine[p]: append mine[p] to per[p]
idx := {}                                  # node id -> []AddrPort
for each peer p in per:
    for round in 0, 1:
        for l in per[p] (observer order):
            if round < len(l) and l[round] not in idx[p] and len(idx[p]) < 8:
                append l[round] to idx[p]
```

(v0.2.1 took observations first come, first served, up to 8 per peer.) Since v0.5.2 the two
addresses an observer contributes for a peer are therefore the two lowest it reported for
that peer (IPv4 before IPv6) that pass these checks, not the first two it listed.

**Confirmed addresses (since v0.5.8;** `confirms`, `server/coord/netmap.go:331-352`**).**
`confirms(p, addr)` holds when `addr`, with an IPv4-mapped address unmapped, **port
included**, equals one of:

- an entry of `p`'s stored `endpoints`;
- `p`'s `public` address (unmapped) with `p`'s `wg_port`, when both are known;
- an entry of `p`'s stored `mapped` (unmapped) whose address is `p`'s `public` address,
  whatever `p`'s `nat` says.

All three come from `p`'s own live state (§6.1). A node that has not synced since the
coordinator started has none, so nothing observed about it counts until it has. An
observation therefore **confirms and never adds**: the first two are candidates already
(§6.3 steps 1 and 3), so in effect the only thing an observation can contribute is a mapping
the node reported on its public address that is not taken on the node's word because its
NAT is not known to keep mappings (`nat` other than `endpoint-independent`): a peer that
reached the node there shows the mapping holds. A coordinator MUST NOT hand out an observed
address that fails this test (it MAY be stricter).

**Changed in v0.5.8 (upstream finding #36).** v0.5.6 and v0.5.7 used `knownAt`: the *IP
address* of `addr` (port not compared) had to be an address of `p`'s `endpoints`, of `p`'s
`mapped`, or `p`'s `public` address; an observer could then add any **port** on such a host.
On a shared public address (an office NAT, a VPN exit) that let a peer behind the same
address offer its own mapping as the node's, and observations were tried before the node's
real mapping. Up to v0.5.5 every usable address a permitted observer reported was taken
(upstream commit ad86eaa).

**Interop note:** the report (03 §5.1) is unchanged and clients need no change; a client of
any version may keep reporting whatever its WireGuard sees. What changes is which reports
have an effect: an observation of a node at a port it did not itself report on that host
(the typical case: the mapping a NAT gave it toward that observer) is no longer offered to
anyone. A node behind an endpoint-dependent NAT is offered to its peers with its own
candidates only, plus a relay-observed mapping that some peer confirmed.

**How long an observation lasts (client; changed in v0.5.7).** The coordinator keeps no
clock on observations: one counts for as long as the observer's latest sync still reports
it. A client since v0.5.7 reports a peer's current endpoint for **15 minutes** after its last
WireGuard handshake with that peer (`observedFor`, `client/daemon/daemon.go:1518-1549`;
the rule is in 03 §5.2); up to v0.5.6 it reported it for 150 s. An idle WireGuard session
has a handshake older than 150 s about every other minute, so up to v0.5.6 an idle peer's
observation came and went, and each time the coordinator raised the map version and sent
every node a map (upstream's account, `client/daemon/daemon.go:1531-1534`). An observed
candidate of §6.3 step 4 therefore stays in peers' maps for about 15 minutes after the
observer's last handshake with the node, instead of about 150 s. A coordinator needs no
change for either client.

### 6.3 Candidate list (`server/coord/netmap.go:354-381`, `server/coord/coord.go:139-159`)

```
candidates(other) = dedupe, skip invalid, cap 24, in this order:
    1. other's reported endpoints, in its order
    2. other's mapped candidates, in its order — only if other.nat == "endpoint-independent",
       and an IPv4 entry only if its address is other.public (unmapped)      (new in v0.3.0; IPv4 test new in v0.5.8)
    3. other.public : other.wg_port      (only if public is valid and wg_port != 0)
    4. idx[other] (addresses where permitted peers confirmed it, §6.2)       (last since v0.5.8)
```

**Changed in v0.5.8 (upstream finding #36):**

- The observed addresses come **last**. Up to v0.5.7 the order was: reported endpoints,
  observed addresses, mapped candidates, public address.
- An IPv4 mapped candidate must be on the address the node's syncs come from
  (`mappedCandidates`, `server/coord/coord.go:139-159`): what a relay's echo says is not
  authenticated, so a relay, or whoever answers in its place, could otherwise name any host
  as the node's mapping. IPv6 entries are not tested. Up to v0.5.7 every `mapped` entry of an
  endpoint-independent node was offered.

Entries are not sorted and not filtered further (a reported endpoint may be private or
IPv6). The coordinator MUST NOT reorder: the order is the peer's preference. Step 2 is the
address relays observed for the node's own UDP socket (07): behind an endpoint-independent
NAT that mapping is the same for every destination but need not keep the WireGuard port, so
step 3's guess can miss it; behind a symmetric NAT mappings are per destination and are not
offered (except as a confirmed observation, §6.2). The public address in step 3 is correct
behind 1:1 NAT (e.g. cloud elastic IPs) and lets peers detect "same NAT" (§12.4).

Since v0.5.7 the lists that steps 1, 2 and 4 draw on have passed the *usable* test of §6.1 (no
zone, not inside `mesh_cidr`, with the one exception noted there); step 3 has not: the
`public` address is used as it was seen.

A reply-only peer's bare entry (§5.2) has no candidates at all.

**Interop note:** clients since v0.4.0 report `mapped`/`nat` only when they run the userspace
datapath (they discover the mapping from their WireGuard socket; `client/daemon/sync.go:168-170`).
Kernel-datapath nodes never get step-2 candidates. A v0.2.x coordinator ignores `mapped`
entirely and uses the v0.2.1 first-come observed index. The client orders candidates itself
before it tries them (§12.4), so the order of steps 2–4 matters to a client only within the
public addresses.

## 7. Relays and tickets

### 7.1 Relays (`server/coord/netmap.go:241-272`)

`relays` = every relay record with `status == "active"` whose node exists and is Active,
and whose `serves` is empty or contains self's tranche id, as
`{name: relay node name, node_id, identity: <name>.relay.<mesh_domain>, priority, endpoints: [{transport, host, port}], serves}`,
sorted by `priority` ascending, then `name`. Omitted when empty.

**`serves` (new in v0.5.8 in the map):** the **names** of the tranches in the relay record's
`serves` (which holds tranche ids), sorted ascending; absent (`omitempty`) when the relay
serves every tranche. (Since v0.5.7 or earlier the coordinator already left a relay out of
the map of a node whose tranche it does not serve; what is new is that the node learns which
of its *peers'* tranches the relay carries.) A client uses a relay for a peer only if `serves`
is absent or holds the peer's `tranche` (§12.3). Relays themselves are sent the ids (08).

**Interop note:** a relay with no endpoints would be emitted with `"endpoints": null`; this is
unreachable in v0.5.8 because the store refuses an `active` relay without endpoints (08 §3.1),
but clients MUST tolerate it.

### 7.2 Tickets (`server/coord/netmap.go:73-113,234-264`)

`tickets` = `SignedTickets` over
`{src_node: self.id, src_key: self.wg_pubkey, dsts: [peer.wg_pubkey for every peer in
peers, reply-only included, in peer order] (always an array), issued: now, expires:
lease_expires}`, signed with the coordinator's ticket key (07 for format and use). Omitted
if the coordinator has no ticket key (stores that predate relays and have not run the
relay migration). This is the **legacy bundle**, valid at any relay; v0.5.8 still sends it in
every non-quarantined map, for relays and clients from before v0.5.8.

**`relay_tickets` (new in v0.5.8):** a JSON object keyed by **relay name** (the `name` of
§7.1), one entry per relay in `relays`, each a `SignedTickets` over
`{src_node, src_key, dsts, issued, expires, relay: <that relay's node id>}`, where `dsts` are
the `wg_pubkey`s of the peers, in peer order, whose tranche the relay serves (all peers when
its `serves` is empty; the peer's real tranche, also for a bare entry, §5.2), always an array,
possibly empty. `issued` and `expires` are the map's. A relay refuses a bundle whose `relay`
names another node id (08); a relay learns from its own bundle only the peers it may carry
traffic for (upstream findings #38, #103). Omitted (`omitempty`) when there are no relays or
no ticket key. Both forms are signed only once the coordinator has decided to send the map
(`signTickets`).

A client registers at a relay with that relay's entry of `relay_tickets` when there is one,
else with `tickets`; a relay for which it has neither is not used
(`UpdateTickets`, `client/relaynet/relaynet.go:238-287`).

Tickets are signed anew for every map that is sent, with that map's `issued` and
`lease_expires`. Since v0.5.7 they are left out of the comparison that decides whether a
new version changes a node's map (03 §5.9); since v0.5.8 that comparison does cover what the
tickets will say — the legacy bundle's `dsts` and, per relay, its node id and `dsts`
(`mapDigest`, `server/coord/limits.go:138-163`) — but not their times or signatures. So a
node gets new tickets only with a map it is sent for another reason: a change of its map
(including of a relay's destination set), or the refresh once less than half of the
lease is left. A node that keeps syncing is therefore sent new tickets at the latest about
half a lease (12 h) after its last ones; up to v0.5.6 it got new ones with every version.

`revoked_serials` is used by clients since v0.3.0 only to refuse relay TLS certificates (§12.3);
peers are authenticated by their WireGuard keys, not certificates, so the list does not
affect peer configuration. (No v0.2.x client uses the list.)

### 7.3 Quarantined maps

Summarized from §4: `quarantined: true`, `peers: []`, `inbound: []`,
`dns: [self record]`, `search_domains: []`, no `relays`, no `tickets`, no `relay_tickets`; `self` (including
`public_addr`), `revoked_serials`, `dns_upstreams` and, since v0.5.7, `mesh_ranges` are
filled normally. A quarantined node therefore keeps the mesh ranges routed to its mesh
interface (§11.1) while it has no peers: what it sends to a mesh address is dropped in its
tunnel. **Since v0.5.8** a client applying a quarantined map also gives its DNS stub no
records, the self record included, and answers the short names of its last live map NXDOMAIN
(§14.4).

### 7.4 Peers without live state

After a coordinator restart, a peer that has not yet synced appears (if visible) with no
`endpoints`, `pq_port: 0`, no `ssh_port`, no `client_version` and no `instance`; as a reply-only
peer it gets the full entry (§5.2: it sends no token yet, as far as the coordinator knows),
unless `-withhold-from-old-clients` is set. Its own sync then changes
the live state and raises the version; every node whose map that changes receives an
updated map (03 §5.4, §5.9). Up to v0.5.6 every node received one. Since v0.5.8 the
coordinator holds back maps for the first 5 s after it starts from nodes that hold one, so
that most nodes have reported before maps are built (03).

---

# Part B — Wire schema

## 8. `NetMap` JSON (`core/api/api.go:265-517`)

The decoded `payload` of a `SignedNetMap` (03 §5.6). Fields added since v0.2.1:
`dns_upstreams` (v0.5.0), `mesh_ranges` (v0.5.7, §3.1), and **new in v0.5.8**
`relay_tickets` (§7.2), `Relay.serves` (§7.1), `Peer.mlkem_static_sha256` (§5.3) and
`Peer.instance` (§5.4). No field was removed or changed its type, but **`Peer.mlkem_static_pubkey`
has `omitempty` since v0.5.8**: it is absent when the hash is sent instead, which happens
only to a client that lists `kem-hash`. A receiver ignores fields it does not know (03 §1),
which is what a client up to v0.5.7 does with the v0.5.8 fields.

### 8.1 `NetMap`

| JSON | Type | Presence | Meaning |
|---|---|---|---|
| `version` | uint64 | always | map version (03 §5.5); since v0.5.7 the versions a node is sent may skip, and a map may carry the version the node already holds (§10) |
| `issued` | time | always | build time (UTC); clients reject maps older than the current one (§10) |
| `lease_expires` | time | always | `issued + 24 h`; fail closed after this |
| `mesh_domain` | string | always | e.g. `"mesh.example.net"` |
| `self` | `Self` | always | |
| `peers` | []`Peer` | always (array) | |
| `inbound` | []`InboundRule` | always (array) | new connections this node accepts |
| `dns` | []`DNSRecord` | always (array) | names this node may resolve; since v0.5.1 also names outside `mesh_domain` that the node answers itself (overrides, §5.1, §14.1) |
| `search_domains` | []string | always (array) | tranche zones this node can see (plus `mesh_domain` when it receives a record directly under it, §5.1) |
| `dns_upstreams` | []string | omitempty | **new in v0.5.0**: `"ip:port"` resolvers for non-mesh names, in order, before the node's own (§14.3); absent: the node keeps its own resolvers. Sent to every node, quarantined ones included |
| `revoked_serials` | []string | omitempty | lowercase hex serials (§4) |
| `quarantined` | bool | omitempty | node may only talk to the coordinator |
| `relays` | []`Relay` | omitempty | |
| `mesh_ranges` | []Prefix | omitempty | **new in v0.5.7**: the mesh's address ranges, the deployment's `mesh_cidr` (§3.1); in every map of a coordinator since v0.5.7, quarantined ones included; absent from a coordinator up to v0.5.6. The node routes them to its mesh interface while its tunnel is up (§11.1); a v0.5.8 node also ignores every mesh address outside them |
| `tickets` | `SignedTickets` | omitempty | `{payload: base64, sig: base64}` (07): the legacy bundle, for any relay (§7.2) |
| `relay_tickets` | object: relay name → `SignedTickets` | omitempty | **new in v0.5.8**: one bundle per relay in `relays`, naming that relay and only the peers it serves (§7.2). In the payload as upstream encodes it, the key stands after `tickets`, last |

### 8.2 `Self`

| JSON | Type | Presence | Meaning |
|---|---|---|---|
| `node_id` | string | always | |
| `name` | string | always | node label |
| `fqdn` | string | always | `<name>.<tranche>.<mesh_domain>` |
| `tranche` | string | always | tranche name |
| `tranche_level` | int | always | |
| `exposed` | bool | always | |
| `owner` | string | always | owner's **username** |
| `mesh_ip4` | Addr | always | |
| `mesh_ip6` | Addr | omitzero | |
| `prefix4` | Prefix | always | tranche subnet |
| `key_expires_at` | time | always | |
| `public_addr` | Addr | omitzero | address the coordinator saw this node's last sync from |

### 8.3 `Peer`

| JSON | Type | Presence | Meaning |
|---|---|---|---|
| `node_id`, `name`, `fqdn`, `tranche` | string | always | |
| `wg_pubkey` | bytes (base64) | always | 32-byte Curve25519 key |
| `mlkem_static_pubkey` | bytes (base64) | omitempty (since v0.5.8; always present up to v0.5.7) | ML-KEM-768 encapsulation key (1184 bytes); absent when `mlkem_static_sha256` is sent |
| `mlkem_static_sha256` | bytes (base64) | omitempty | **new in v0.5.8**: SHA-256 of the raw ML-KEM key, in place of the key, only to a client that listed `kem-hash` (§5.3) |
| `instance` | string | omitempty | **new in v0.5.8**: the peer's session token, only when `may_open` (§5.4) |
| `mesh_ip4` | Addr | always | |
| `mesh_ip6` | Addr | omitzero | |
| `endpoints` | []AddrPort | omitempty | candidates, preference order (§6.3); absent in a bare entry (§5.2) |
| `pq_port` | uint16 | always | peer's PQ port; 0 = unknown, and in a bare entry |
| `ssh_port` | uint16 | omitempty | peer's managed sshd port |
| `client_version` | string | omitempty | peer's last reported release (sanitized, §5) |
| `may_open` | bool | always | self may open connections to this peer |
| `ports` | []PortRange | omitempty | ports self may open (informational; the peer enforces) |

`name`, `fqdn` and `tranche` are present in every entry, as `""` in a bare one (§5.2). In the
payload as upstream encodes it the keys stand in this order: `node_id`, `name`, `fqdn`,
`tranche`, `wg_pubkey`, `mlkem_static_pubkey`, `mlkem_static_sha256`, `instance`, `mesh_ip4`,
`mesh_ip6`, `endpoints`, `pq_port`, `ssh_port`, `client_version`, `may_open`, `ports`.

### 8.4 `InboundRule`, `DNSRecord`, `Relay`, `RelayEndpoint`, `PortRange`

| Type | JSON fields |
|---|---|
| `InboundRule` | `peer` (node id, diagnostics only), `sources` ([]Prefix, always), `ports` ([]PortRange, always) |
| `DNSRecord` | `name` (FQDN, no trailing dot; under `mesh_domain`, or since v0.5.1 any other name for an override), `addr` (Addr; since v0.5.1 `0.0.0.0` or `::` is possible on an operator-defined record) |
| `Relay` | `name`, `node_id`, `identity`, `priority` (uint32), `endpoints` ([]RelayEndpoint, no omitempty → `null` if nil), `serves` ([]string of tranche names, omitempty; new in v0.5.8, §7.1) |
| `Tickets` (payload of a `SignedTickets`) | `src_node`, `src_key`, `dsts`, `issued`, `expires`, and since v0.5.8 `relay` (node id, omitempty: empty = any relay) (`core/api/api.go:336-346`; 07) |
| `RelayEndpoint` | `transport` (`"udp"` \| `"tls"`), `host` (name under `relay_domain` or IP literal), `port` (uint16) |
| `PortRange` | `proto` (`"tcp"` \| `"udp"`), `from`, `to` (inclusive, uint16) (`core/model/model.go:525-529`) |

### 8.5 Example (node `vps` in tranche `cloud`, default policy, a v0.5.8 coordinator; both `vps` and `mac` send a session token, `vps` did not list `kem-hash`)

```json
{
  "version": 4182,
  "issued": "2026-11-20T03:04:05.123456Z",
  "lease_expires": "2026-11-21T03:04:05.123456Z",
  "mesh_domain": "mesh.example.net",
  "self": {
    "node_id": "b7q2…vps", "name": "vps", "fqdn": "vps.cloud.mesh.example.net",
    "tranche": "cloud", "tranche_level": 1, "exposed": false, "owner": "alice",
    "mesh_ip4": "10.97.0.1", "prefix4": "10.97.0.0/16",
    "key_expires_at": "2027-05-19T03:04:05.123456Z", "public_addr": "203.0.113.7"
  },
  "peers": [
    {
      "node_id": "a1x9…mac", "name": "", "fqdn": "", "tranche": "",
      "wg_pubkey": "AAAA…AAA=", "mlkem_static_pubkey": "…",
      "mesh_ip4": "10.96.0.1",
      "pq_port": 0,
      "may_open": false
    },
    {
      "node_id": "c4m0…web", "name": "web", "fqdn": "web.edge.mesh.example.net", "tranche": "edge",
      "wg_pubkey": "…", "mlkem_static_pubkey": "…", "instance": "5f0c9e1a2b3d4c6e",
      "mesh_ip4": "10.98.0.1", "pq_port": 41821, "ssh_port": 41822, "client_version": "v0.5.8",
      "may_open": true,
      "ports": [{"proto": "tcp", "from": 1, "to": 65535}, {"proto": "udp", "from": 1, "to": 65535}]
    }
  ],
  "inbound": [
    {"peer": "a1x9…mac", "sources": ["10.96.0.1/32"],
     "ports": [{"proto": "tcp", "from": 1, "to": 65535}, {"proto": "udp", "from": 1, "to": 65535}]}
  ],
  "dns": [
    {"name": "vps.cloud.mesh.example.net", "addr": "10.97.0.1"},
    {"name": "web.edge.mesh.example.net", "addr": "10.98.0.1"}
  ],
  "search_domains": ["cloud.mesh.example.net", "edge.mesh.example.net"],
  "relays": [
    {"name": "aws", "node_id": "r5t…", "identity": "aws.relay.mesh.example.net", "priority": 10,
     "endpoints": [{"transport": "udp", "host": "aws.relays.example.net", "port": 443}]}
  ],
  "mesh_ranges": ["10.96.0.0/12"],
  "tickets": {"payload": "…", "sig": "…"},
  "relay_tickets": {"aws": {"payload": "…", "sig": "…"}}
}
```

(`mac` is a bare reply-only entry, §5.2. Had `mac` or `vps` sent no token, `mac`'s entry would
be the full one: `"name": "mac"`, `"fqdn": "mac.core.mesh.example.net"`, `"tranche": "core"`,
its `endpoints` — for a userspace-datapath `mac` behind an endpoint-independent NAT with
`mapped: ["198.51.100.20:62011"]` and syncs from `198.51.100.20`,
`["192.168.1.10:41820", "198.51.100.20:62011", "198.51.100.20:41820"]` — `pq_port`,
`client_version`, and still no `ports` and no `instance`. Had `vps` listed `kem-hash` and held
the map the coordinator last sent it, `mlkem_static_pubkey` would be replaced by
`"mlkem_static_sha256": "<44 characters>"` for each peer that map had. The deployment's
`mesh_cidr` is `10.96.0.0/12`, which holds every mesh address of the example.)

Quarantined example (compact):

```json
{"version":4190,"issued":"2026-11-20T04:00:00Z","lease_expires":"2026-11-21T04:00:00Z","mesh_domain":"mesh.example.net","self":{"node_id":"b7q2…vps","name":"vps","fqdn":"vps.cloud.mesh.example.net","tranche":"cloud","tranche_level":1,"exposed":false,"owner":"alice","mesh_ip4":"10.97.0.1","prefix4":"10.97.0.0/16","key_expires_at":"2027-05-19T03:04:05.123456Z","public_addr":"203.0.113.7"},"peers":[],"inbound":[],"dns":[{"name":"vps.cloud.mesh.example.net","addr":"10.97.0.1"}],"search_domains":[],"revoked_serials":["3f9a…"],"quarantined":true,"mesh_ranges":["10.96.0.0/12"]}
```

---

## 9. Worked examples

World (from `core/policy/policy_test.go:17-45`, node ids = names, mesh domain
`mesh.example.net`): tranches `core` (level 0), `cloud` (1, routable), `edge` (2, exposed,
routable), `gate` (3, exposed, gate). Users alice, bob, svc, all active; group `ops` =
{alice, bob}. Nodes: alice owns `mac` (core), `vps` (cloud), `web`, `web2` (edge); bob owns
`bobvps` (cloud); svc owns `zp`, `zp2` (gate). Default policy unless stated. Port set
"all" = `[tcp 1-65535, udp 1-65535]`.

### 9.1 Default policy

| Map of | Peer | out (`ports`) | in (inbound rule) | `may_open` | DNS record |
|---|---|---|---|---|---|
| mac | vps | all | ∅ (cloud→core closed) | true | yes |
| mac | web, web2 | all | ∅ | true | yes |
| mac | bobvps | ∅ (rule `*→self`: owner differs) | ∅ (ceiling) | — not listed | — |
| mac | zp, zp2 | ∅ (owner differs) | ∅ (ceiling) | — not listed | — |
| vps | mac | ∅ (ceiling) | all | **false** (reply-only; bare entry if both send a token, §5.2) | no |
| vps | web, web2 | all | ∅ | true | yes |
| web | mac, vps | ∅ | all | false (reply-only; bare or full as above) | no |
| web | web2 | all | all | true | yes |
| zp | anyone | ∅ | ∅ | — no peers | — |

Search domains: mac → `cloud.…, core.…, edge.…`; vps → `cloud.…, edge.…`; web → `edge.…`.
Policy-test vectors (`Check(src,dst,"tcp",443)`): mac→vps allowed; mac→web allowed;
vps→mac `ceiling`; web→vps `ceiling`; web→web2 allowed; zp→zp2 `ceiling`; zp→web
`ceiling`; vps→bobvps `owner-scope` (`core/policy/policy_test.go:47-69`).

**Gate below another tranche (new in v0.5.8; `core/policy/policy_test.go:111-161`).** Add a
tranche `iot` (level 4) with a node `cam`, and a second gate tranche `gate2` (level 5) with a
node `zp3`, all owned by svc, and the policy `* → *` on all ports. `Check(zp, x, "tcp", 443)`
is `ceiling` for x = cam, zp3, zp2, web and mac, and `Grants(zp, x)` is ∅ for each; web→cam
is allowed (edge is above iot). A pinhole `zp → cam tcp/554` grants nothing; a route
`gate node zp → cam tcp/8080` grants `[tcp 8080-8080]`. If zp were in `iot` instead, that
route would grant nothing. Up to v0.5.7, zp→cam, zp→zp3 and the pinhole were all allowed.

### 9.2 Pinhole `edge → vps tcp/9090` (expires in 1 h)

`Grants(web, vps)` = owner(all) ∩ pin(tcp 9090) = `[tcp 9090-9090]`. web's map lists vps
with `may_open: true`, `ports: [tcp 9090-9090]`, a DNS record for vps and search domain
`cloud.…`; vps's map lists web (`may_open: true`, ports all) **and** an inbound rule from
web for `[tcp 9090-9090]`. tcp/9091 stays closed (`ceiling`). If the pinhole pointed at
bobvps instead, web→bobvps is denied at `owner-scope` (no rule grants alice bob's node).
At `expires_at` the pinhole stops counting (`core/policy/policy_test.go:71-90`); the next
map vps applies drops the inbound rule and — new in v0.3.0 — cuts web's established
connections to tcp/9090 on vps (§13.1 rule 6). Since v0.5.6 the coordinator sends that map
when `expires_at` passes (03 §5.5; `TestExpirySendsNewMaps`,
`server/coord/limits_test.go:583-630`); up to v0.5.5 it came with the next unrelated change.

### 9.3 Route `gate tranche → web tcp/8080`, active, review in 1 h

`Grants(zp, web)` = (∅ ∪ route) ∩ (∅ ∪ route) = `[tcp 8080-8080]`, although no rule grants
svc anything on alice's node. zp's map: peer web, `may_open: true`, `ports: [tcp 8080]`,
DNS record `web.edge.…`, search domains `edge.…, gate.…`; no inbound rule. web's map:
peers zp and zp2 as reply-only (`may_open: false`, no DNS; since v0.5.8 bare entries, §5.2,
when web and the gate node both send a token or the coordinator withholds) with inbound rules
`[tcp 8080-8080]` from each; zp→web tcp/8081 denied. A disabled route grants nothing
(`core/policy/policy_test.go:92-109`).

### 9.4 Group rule `group:ops → user:bob [tcp 22, tcp 8000-8100]`

`Grants(vps, bobvps)` = `[tcp 22-22, tcp 8000-8100]` (two ranges, tcp/8101 denied).
`Grants(bobvps, vps)` = ∅ (no rule targets alice's nodes for bob), so bobvps sees vps as
reply-only with an inbound rule for those ports (`core/policy/policy_test.go:163-173`).

### 9.5 Inactivity and restriction

- vps quarantined: every pair involving vps is ∅; vps disappears from all maps, the serials
  of its unexpired node certificates (current, previous and every other on record, since
  v0.5.8) and service certificates appear in everyone's `revoked_serials`, and vps's own map
  is the quarantined form (`server/coord/relay_test.go:800-820`,
  `server/coord/limits_test.go:211-236`).
- mac's `key_expires_at == now`: mac is not active (strict `now < key_expires_at`).
- mac `restrict_scope = "tranche:edge"`: mac→vps ∅ (step `restriction`), so vps is no
  longer in mac's map at all (vps→mac is ∅ by ceiling); mac→web still all.
- mac `restrict_scope` = `" "`, `","`, `"*"`, `"nonsense"` or `"tranche:"`: mac→web ∅ (step
  `restriction`) for each (new in v0.5.8 for `"*"`, which up to v0.5.7 lifted the
  restriction).
- alice suspended: all of alice's nodes are inactive
  (`core/policy/policy_test.go:175-210`).
- `node demote web cloud` (web moves edge → cloud): web's old node certificate and its
  service certificates move to `revoked_certs` and stay in every map's `revoked_serials`
  until they expire, although web itself stays active (`server/hostctl/commands.go:356-382`).
  Since v0.5.8 every live node certificate on record moves too, and `node rename` does the
  same.

### 9.6 Managed SSH port (`server/coord/coord_test.go:727-795`)

Policy: `user:alice → tranche:cloud [tcp 22] ssh_as [alice]` and
`user:alice → tranche:edge [tcp 443]`. vps and web report `ssh_port: 41822`.
mac's map: vps `ports = [tcp 22-22, tcp 41822-41822]`, `ssh_port: 41822`; web
`ports = [tcp 443-443]` (no 22, so no 41822). vps's map (after vps reports 41822): inbound
rule from mac includes `tcp 41822`. An `ssh_port` of 0 or 22 adds nothing.

### 9.7 Endpoint candidates (`TestObservedEndpoints`, `server/coord/relay_test.go:569-652`)

vps's syncs arrive from `203.0.113.9`; it reports `wg_port: 51820` and `endpoints:
["192.168.1.10:51820", "127.0.0.1:9", "0.0.0.0:51820", "[fe80::1]:51820", "10.0.0.5:51820"]`
(the loopback, unspecified and link-local entries are discarded at sync, §6.1; the test's
`mesh_cidr` does not cover `10.0.0.5`). mac (active, may open to vps) reports `observed` for
vps at `198.51.100.66:41820` (an address vps never reported), `203.0.113.9:40000` (vps's
public address, a port vps never reported), `127.0.0.1:9`, and `203.0.113.9:41000` twice.
Peers then receive vps with these `endpoints` (own = `192.168.1.10:51820, 10.0.0.5:51820`):

| vps reports | v0.5.8 candidates |
|---|---|
| `nat: "endpoint-independent"`, `mapped: ["203.0.113.9:41000"]` | own, `203.0.113.9:41000`, `203.0.113.9:51820` |
| `nat: "endpoint-independent"`, `mapped: ["198.51.100.66:41820"]` (a mapping on another host than its syncs') | own, `203.0.113.9:51820` |
| `nat: "unknown"`, `mapped: ["203.0.113.9:41000"]`, mac's observations as above | own, `203.0.113.9:51820`, `203.0.113.9:41000` (confirmed by mac, last) |
| the same, mac observes only the first two addresses | own, `203.0.113.9:51820` |
| `nat: "symmetric"`, `mapped: ["203.0.113.9:4000", "203.0.113.9:4001"]` | own, `203.0.113.9:51820` |

mac's observations at `198.51.100.66:41820` and `203.0.113.9:40000` never count. Up to v0.5.7
the second did (vps was known at that host), and it came second, before the mapping. An
observation by a node with no grant either way with vps is ignored. If ten permitted
observers each confirm three addresses for vps, idx takes the first address of each observer
in observer-id order, then second addresses, until 8 are taken; no observer's third address
is ever used.

### 9.8 Unusable addresses and mesh ranges (new in v0.5.7; `server/coord/limits_test.go:631-660`)

Deployment `mesh_cidr = ["10.96.0.0/12"]`; mac (core) may open to vps (cloud). vps syncs
with `endpoints: ["[2001:db8::1%eth0]:51820", "[fe80::1%en0]:51820", "10.97.0.9:51820",
"[::1]:51820", "192.168.1.10:51820"]`, `wg_port: 51820`. The first has a zone, the second
is link-local (and has a zone), the third lies inside `mesh_cidr`, the fourth is loopback:
all four are dropped at sync (§6.1) and only `192.168.1.10:51820` is stored. mac's map then
has `"mesh_ranges": ["10.96.0.0/12"]` and lists vps with `endpoints` =
`["192.168.1.10:51820", "<vps's public address>:51820"]` (§6.3 steps 1 and 3). Up to v0.5.6
the list began with `[2001:db8::1%eth0]:51820` and `10.97.0.9:51820`; link-local and
loopback addresses were dropped then too.

What a client makes of the list it is given is in §12.5; what it does with `mesh_ranges`
in §11.1.

---

# Part C — Client

## 10. Accepting a map

Verification and persistence are in 03 §5.6 and §6.2. A client applies every verified map
in full (no diffing at the protocol level), except that **a client MUST NOT apply a
verified map whose `issued` is earlier than the `issued` of the map it currently holds**,
except after a corrected forward clock jump (below)
(new in v0.3.0, finding #10): a correctly signed but older map replayed within its lease
could otherwise undo a quarantine, a revocation or a narrowed rule. Such a map is ignored
(neither applied nor persisted) and reported as an error ("received a network map issued …,
older than the current one …"); a map with an equal `issued` is accepted. `version` is not
compared (`takeMap`, `client/daemon/sync.go:312-354`; `newerMap`, `client/daemon/sync.go:356-372`).
**New in v0.4.0:** if the held map's `issued` is more than 5 minutes ahead of the client's
clock, a map whose `issued` is within 5 minutes of the client's clock replaces it (a replay
can't be fresher than its original). Lease handling is in 03 §6.3 and §10.2.

**New in v0.5.8:** a map that passes this test and names ML-KEM keys by hash is next
completed from the keys the client keeps (§5.3); if a key is missing it is neither applied
nor persisted, the held map stays, and the client asks again at once with `need_kem`. Only a
complete map is applied and persisted, together with its keys.

"The map it currently holds" is, in order: the last map applied in this session; at
session start, the persisted map if it verifies. **Changed in v0.5.7:** a persisted map
whose lease is over is no longer set aside: the closed map made from it is applied (§10.2).
Up to v0.5.6 the node then held no map. Either way any map is accepted next, because the
closed map's `issued` is the zero time. The same closed map replaces the held one on two
more occasions, after which any map is accepted again: lease expiry (`expireLease`,
`client/daemon/apply.go:168-198`) and a 401 from sync (`client/daemon/sync.go:278-301`).

**Interop note (coordinator clock):** if the coordinator's clock steps backwards, nodes
since v0.3.0 ignore every new map until the coordinator's `issued` passes the held one, or until
the held map's lease expires (then the closed map resets the comparison). Each ignored map is
followed by a new sync after the error backoff (1 s doubling to 60 s, 03 §6.1); v0.3.x clients
re-synced at once, in a tight loop. v0.2.x clients have no such check.

### 10.1 Versions a client sees (changed in v0.5.7 on the coordinator)

Since v0.5.7 the coordinator remembers the map it last sent each node, holds back a new
version that would tell the node nothing new, and sends the node its map again once half
of its lease has run. The rule, its requirements on both sides and the `known_version` a
client must report are specified in 03 §5.9. For the acceptance rule of §10 it means that a
client of any version now meets three things a coordinator up to v0.5.6 did not produce:

1. **A map is not sent again.** While the mesh's version moves for reasons that leave this
   node's map as it is, the node's sync is not answered with a map: it ends with 204 at its
   deadline and the node asks again with the same `known_version`
   (`client/daemon/sync.go:152-158,258-267`). A 204 no longer says that the version the
   node holds is the mesh's current one.
2. **Versions skip.** The next map carries the then-current version, however many versions
   passed without a map for this node.
3. **The same version comes again.** A lease refresh in a mesh whose version has not moved
   is a map with the `version` the node already holds, a later `issued` and
   `lease_expires`, and newly signed `tickets`. Up to v0.5.6 nothing renewed a lease there:
   it ran out after 24 h, the node failed closed (§10.2), asked with `known_version: 0`
   and got a map.

All three are safe under §10 because the client orders maps by `issued` and by nothing
else. `newerMap` (`client/daemon/sync.go:367-372`) accepts a verified map when the node
holds none or when the map's `issued` is not before the held one's; it does not read
`version`. A map with the held version and a later `issued` is therefore applied in full
and persisted like any other (`client/daemon/sync.go:340-345`), which replaces the held
lease and tickets; a gap in the versions is not noticed; and `version` is used for one
thing only, the `known_version` of the next sync.

A client MUST decide by `issued` as §10 says and MUST NOT require a map's `version` to be
greater than, or different from, the version it holds. A client that applied only maps with
a greater `version` would drop every lease refresh in a quiet mesh and fail closed there
about once a day.

**Interop note:** clients since v0.3.0 order maps by `issued`, and v0.2.x clients apply
whatever verifies, so no released client needs a change for a coordinator since v0.5.7. With a
coordinator up to v0.5.6 a client is sent a map for every version, as before.

### 10.2 Failing closed: the closed map (changed in v0.5.7)

A node *fails closed* when it may no longer act on the map it holds. Since v0.5.7 it then applies
a **closed map** built from the held one (`closedMap`, `client/daemon/daemon.go:736-748`),
through the same code that applies a map from the coordinator (§11–§14). The closed map is
local: it is never sent, and it is not persisted (the state file keeps the last signed map
from the coordinator, 03 §6.2).

| Field | In the closed map |
|---|---|
| `self` | the held map's, whole (node id, names, tranche, `mesh_ip4`, `mesh_ip6`, `prefix4`, `key_expires_at`, `public_addr`) |
| `mesh_domain` | the held map's |
| `search_domains` | the held map's |
| `dns_upstreams` | the held map's |
| `mesh_ranges` | the held map's (as received; they are tested again when applied, §11.1) |
| `lease_expires` | a time that is not in the future: the held map's `lease_expires`, or the current time for a 401 |
| `version` | 0 |
| `issued` | the zero time |
| `peers`, `inbound`, `dns`, `revoked_serials`, `relays`, `tickets` | empty / absent |
| `quarantined` | false |

If the node holds no map at all (a 401 before any map was applied), the closed map has only
`lease_expires`.

**When it is applied** (three moments, and no other):

1. **The lease runs out.** **Changed in v0.5.8:** the lease is over when the wall clock
   reaches `lease_expires` **or** when as much time as the lease had left when the map
   arrived has passed on the monotonic clock, whichever is first (`leaseValidLocked`,
   `client/daemon/apply.go:183-198`; upstream finding #126). The maintenance loop wakes at
   that moment, and the check also runs on a wake from sleep or a network change
   (`client/daemon/maintain.go:76-77`, `client/daemon/netwatch.go:170`). If the held map is
   not already a closed one, the client logs `network map lease expired; removing all peers
   until the coordinator answers` and applies the closed map with the held `lease_expires`,
   once (`expireLease`, `client/daemon/apply.go:168-181`). (Up to v0.5.7 a 30 s tick tested
   the wall clock only, and applied the closed map while the held map still had a peer or,
   in v0.5.7, a DNS record.)
2. **A sync is answered 401.** The client applies the closed map with `lease_expires` =
   now (`failClosed`, `client/daemon/apply.go:157-166`) and, **since v0.5.8**, keeps syncing:
   at once if its state now holds another certificate than the refused one, else after 30 s
   doubling to 15 minutes, with a status error that names the refusal
   (`client/daemon/sync.go:278-301`; 03 §6.1). Up to v0.5.7 it recorded `the coordinator
   rejected this node (revoked or deleted); run subspace up again to re-enroll` and ended its
   sync loop.
3. **The session starts with a cached map whose lease is over** (daemon start, `subspace
   up` on an enrolled node, the re-execution after an update): the persisted map is
   verified against the pinned coordinator key and, if its `lease_expires` is not in the
   future, the closed map made from it is applied before the first sync
   (`applyStored`, `client/daemon/daemon.go:551-582`). **Since v0.5.8** the same happens when
   the persisted map names an ML-KEM key by hash that is not stored with it (§5.3). A
   persisted map that does not verify is not used, and the node holds none.

**What applying it does:**

- The mesh address stays, or at a session start is set (§11); the mesh ranges are routed to
  the mesh interface (§11.1).
- Every WireGuard peer is removed, PSKs are forgotten, the PQ exchange has no peers, relays
  are released and no ticket is used (§12.1, §12.3). The routes to the peers' addresses
  stay (05 §5.4).
- The inbound rule list is empty: nothing new is admitted and every connection a peer
  opened is cut (§13.1 rules 6 and 8).
- The DNS stub keeps the mesh domain and has no records in it: every name in the mesh
  domain answers NXDOMAIN, the node's own included (§14.4); **since v0.5.8** the short names
  the last live map made resolvable answer NXDOMAIN too instead of being forwarded. The OS
  installation is left as it is, because `mesh_domain`, `search_domains` and
  `dns_upstreams` are unchanged (§14.2).
- The next sync sends `known_version: 0`, and the next verified map is accepted whatever
  its `issued` (§10). (Up to v0.5.7, on a 401 there was no next sync.)

The effect is that mesh traffic and mesh names go nowhere, instead of somewhere else: a
packet to a mesh address is routed into the tunnel, which has no peer for it and drops it
(05 §5.4), and a mesh name does not resolve.

**Requirements.** For as long as its tunnel is up, a client MUST keep routed to its mesh
interface every range of `mesh_ranges` that it accepted from a map (§11.1) and every prefix
a peer has had as `AllowedIPs` since the tunnel came up, whether or not it currently has a
peer there, and it MUST drop a packet that reaches the mesh interface for an address no
current peer has. Failing closed, a peer leaving the map and quarantine MUST NOT remove
these routes. With the lease over, a client MUST NOT answer a name in the mesh domain from
the records of the expired map and MUST NOT forward the query (§14.1): it answers NXDOMAIN.
The requirements of 03 §6.3 (no peers, relays or tickets from a map whose lease is over)
are unchanged. What is normative is that mesh traffic and mesh names do not fall through to
the host's other routes and resolvers; the closed map as a data structure, its `version`
0 and the log line are how v0.5.7 and v0.5.8 do it.

**Interop note (clients up to v0.5.6):** there, failing closed removed the peers **and the
routes to them**, and no route covered the mesh ranges. A packet to a mesh address then
followed whatever other route of the host matched it, in practice the default route: it
left the host unencrypted toward the local network's gateway. Mesh names were no better.
At lease expiry and on a 401 the client applied `{self, lease_expires}` and
`{lease_expires}` respectively, maps with an empty `mesh_domain`, and the stub is updated
only from maps that have one: it kept answering with the records of the expired map, which
pointed at addresses that had just lost their routes. At a start with an expired cached map
nothing was applied: no address, no stub domain and no OS installation until the first map,
so mesh names went to the system's resolvers. (Upstream finding #28.) None of this is
visible to a coordinator or a peer; it concerns where a node's own traffic and queries go
while it is cut off.

**Interop note (coordinator up to v0.5.6):** without `mesh_ranges` in its maps a v0.5.7
client can only keep the routes to the peers it has had since its tunnel came up; a mesh
address it never had a peer for, and every mesh address after a start with an expired
cached map, is still reached by the host's other routes. A v0.5.8 client sets no address and
configures no peer from such maps at all (§11.1).

Vector (`TestClosedMap`, `client/daemon/failclosed_test.go:17-44`): held map version 7,
lease over one minute ago, `mesh_domain: "mesh.example"`, `self: {node_id: "n1", mesh_ip4:
"10.97.0.5"}`, one peer, one inbound rule, DNS record `db.core.mesh.example → 10.96.0.9`,
`search_domains: ["core.mesh.example"]`, `dns_upstreams: ["1.1.1.1:53"]`, `mesh_ranges:
["10.96.0.0/12"]`, one relay. The closed map has the same `self`, `mesh_domain`,
`search_domains`, `dns_upstreams` and `mesh_ranges`; no peers, inbound rules, DNS records
or relays, no tickets; version 0; and a `lease_expires` that is not in the future. From no
held map: no peers and a `lease_expires` that is not in the future.

## 11. Mesh address

If `self.mesh_ip4` is valid and differs from the current interface address, the client
sets it on the mesh interface (as a /32 host address; 05) and makes it the inbound filter's
only local address (§13.1 rule 1) (`client/daemon/apply.go:227-246`). **Since v0.5.8** it does
so only if the address lies inside one of the mesh ranges it accepted from the map (§11.1);
otherwise the address is not set, the client logs `the network map names addresses outside
the mesh's private ranges; they are ignored` once per distinct set, and shows the error in
status (`client/daemon/apply.go:413-422`). The previous address
is not removed from the interface, but connections to it are cut (§13.1 rule 7).

The closed map carries the held map's `self` (§10.2), so failing closed leaves the address
in place, and since v0.5.7 a session that starts from a cached map whose lease is over has
its address from the start.

### 11.1 Mesh ranges (new in v0.5.7; `meshRanges`, `client/daemon/daemon.go:750-769`; `client/daemon/apply.go:227-252`)

First, before the address and any peer are configured, the client takes the map's
`mesh_ranges` (§3.1) and keeps the entries that pass all of these tests (`meshRanges`):

1. the prefix is valid (the zero value, JSON `""`, is not);
2. it is canonical: no bit is set beyond the prefix length (`10.96.0.1/12` fails);
3. it lies **wholly** inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`:
   one of those blocks has a prefix length no greater than the entry's and contains its base
   address (**changed in v0.5.8**, upstream finding #111; up to v0.5.7 only the base address
   was tested with Go `netip.Addr.IsPrivate`, so `192.168.0.0/13`, which runs to
   `192.175.255.255`, passed);
4. its prefix length is at least 8;
5. fewer than 8 entries have been kept so far.

**Since v0.5.8 the kept ranges bound every mesh address of the map**
(`client/daemon/apply.go:227-246,290-302`): `self.mesh_ip4` (§11) and each peer's
`mesh_ip4` and `mesh_ip6` are used only if inside a kept range; a peer address outside is
dropped from its `AllowedIPs`, and a peer left with no address is not configured at all (not
in WireGuard, the PQ exchange or path selection). Every address dropped is named in one log
line and in the status error. With no kept range (a map without `mesh_ranges`, from a
coordinator up to v0.5.6, or only unacceptable entries) **no address is set and no peer is
configured**. A client SHOULD apply the same bound: an address outside the mesh ranges
becomes a route into the tunnel for traffic that was never the mesh's.

Entries are taken in the map's order. One that fails is skipped without a log line and
the others are still used. An entry that is not a prefix string at all makes the map's JSON
undecodable, and the whole map is ignored like one with a bad signature (03 §5.6).

If at least one entry is kept, the client routes the kept ranges to the mesh interface
(`SetMeshRanges`; mechanics in 05 §5.4). These routes are only ever added: a range once
routed stays routed until the tunnel goes down, whatever later maps carry, and a later map
without the field or with other ranges removes nothing. If adding a route fails, the client
goes on applying the map and records the step `routing the mesh ranges to the tunnel` as
failed; **since v0.5.8** the map is applied again after 2 s, doubling to 5 minutes (30 s at
most while failed closed), with each distinct failure logged once (`the network map is not
applied in full; trying again`) and shown in status (`client/daemon/apply.go:20-47,477-508`);
up to v0.5.7 it was logged and tried again only with the next map.

This happens for every map applied, whatever its lease and whether or not it is
quarantined, and for the closed map, which carries the held map's `mesh_ranges` (§10.2).
The kept ranges are also what the endpoint test of §12.5 and (since v0.5.8) the address
bound above and the fallback-resolver test of §14.2 call the mesh. (In v0.5.7 the endpoint
test used the field as received, not only the entries kept here.)

The tests exist to protect the node from a wrong map; in upstream's words a wrong range
"must not take the node's other traffic into the tunnel". A client SHOULD apply tests at
least as strict before it routes a range from a map. The requirement these routes serve is
in §10.2.

Vector (`TestMeshRanges`, `client/daemon/failclosed_test.go:46-65`): from
`["10.96.0.0/12", "fd7a:5ab::/48", "0.0.0.0/0", "8.8.8.0/24", "10.0.0.0/7", "10.96.0.1/12", ""]`
the client keeps `["10.96.0.0/12", "fd7a:5ab::/48"]`: the third and fourth are not private,
the fifth is wider than a /8, the sixth is not canonical, the seventh is not a prefix. Each
alone: `10.0.0.0/8`, `172.16.0.0/12`, `172.20.0.0/14`, `192.168.0.0/16`, `192.168.7.0/24`,
`fd00::/8` are kept; `192.168.0.0/13`, `/14`, `/15`, `172.16.0.0/11`, `172.0.0.0/8`,
`fc00::/7`, `f800::/5`, `100.64.0.0/10`, `169.254.0.0/16`, `::ffff:10.96.0.0/108` are not.

Vector (`TestApplyKeepsToMeshRanges`, `client/daemon/apply_test.go:28-94`), ranges
`10.96.0.0/12` and `fd7a:5ab::/48`: a peer at `10.96.0.9` and `fd7a:5ab::9` keeps both; a peer
at `10.97.3.1` and `2606:4700:4700::1111` keeps only the first; peers at `8.8.8.8` and at
`192.168.1.10` are not configured, and the status error names all three dropped addresses. A
map whose `self.mesh_ip4` is `192.168.0.77` sets no address; a map whose ranges are
`0.0.0.0/0` and `10.96.0.0/7` sets no address, routes no range and configures no peer.

## 12. Peers (`applyLocked`, `client/daemon/apply.go:208-475`)

### 12.1 Which peers

If the lease is valid (§10.2: by both clocks since v0.5.8) and `quarantined` is false,
**every** entry in `peers` (reply-only peers included) MUST be configured as a WireGuard peer,
except (since v0.5.8) one without an address in the mesh ranges (§11.1); otherwise **no**
peer is configured and relays are released. Peers not in the map MUST be removed (and their
PSKs forgotten). A client MUST NOT configure WireGuard peers that are not in the map.

A client MUST accept a **bare** reply-only entry (§5.2): empty `name`, `fqdn` and
`tranche`, no `endpoints`, `pq_port` 0, no `client_version`. v0.5.8 configures such a peer
with no direct candidates (its WireGuard endpoint is the relay path until the peer's own
handshake shows where it is), no tranche (any relay may carry it, §12.3), PQ endpoints the
relay path only (§12.2), and the oldest wire forms (no large PQ fragments, no `Punch2`). Its
status shows the mesh address in place of the name (`client/daemon/daemon.go:1251-1258,1379`).

Per peer:

- `AllowedIPs` = `[mesh_ip4/32]` plus `[mesh_ip6/128]` if present, each only if inside the
  accepted mesh ranges (since v0.5.8). Nothing else (no subnet
  routes, no exit nodes). The client routes these prefixes to the mesh interface (05 §5.4).
  **Changed in v0.5.7:** the route to a peer's prefix is no longer removed when the peer
  is: it stays until the tunnel goes down, so that a packet to a peer that left, or to any
  peer while the node has failed closed, is dropped in the tunnel (§10.2). Besides these,
  the only routes the client adds are those for the mesh ranges (§11.1).
- Preshared key: the current PQ-derived PSK if one exists, else a fresh **random**
  placeholder (never all-zero) until the PQ exchange completes (06).
- Persistent keepalive (**changed in v0.5.8**, upstream finding W3;
  `client/daemon/apply.go:49-92,276-283,341-344`): 25 s only if this host is behind NAT (none
  of its first 8 local addresses is a public global unicast address, `behindNAT`,
  `client/daemon/daemon.go:794-804`) **and** the map lets the peer open connections to this
  node: an inbound rule has the peer's node id as `peer`, or a `sources` prefix that contains
  one of the peer's mesh addresses (`opensHere`). Otherwise off. Up to v0.5.7 every peer got
  25 s whenever the host was behind NAT.
- `may_open` and `ports` do **not** change the WireGuard configuration; they are shown in
  status only. Direction is enforced by the *peer's* inbound filter.

### 12.2 PQ peers

Each peer is also handed to the PQ exchange with its ML-KEM key (from the map, or completed
from the kept keys, §5.3) and an endpoint list: `(addr of each usable candidate, pq_port)`
if `pq_port ≠ 0`, deduplicated, and then the relay virtual PQ address **last**
(`pqEndpoints`, `client/daemon/apply.go:107-126,334-348`); since v0.5.7 the candidates are
first put through §12.5. **Changed in v0.5.8:** up to v0.5.7 the relay virtual address came
first, and one relay that carried half an exchange kept every later attempt to itself
(upstream findings #38, #97). A peer without `pq_port` (a bare entry) has the relay path
only, until its own messages show where it is.
**Changed in v0.5.8:** `client_version` no longer decides whether Inits are authenticated:
every Init is authenticated and an unauthenticated one is refused, whatever the map says
(`client/pq/pq.go:100-106`; 06 §7.2). Up to v0.5.7 Inits were sent, and accepted,
unauthenticated for a peer whose `client_version` parsed as `vX.Y.Z` below `v0.3.0`
(`pqAuthInit`); every other value got authenticated Inits. What `client_version` selects
since v0.5.8 is whether the first Init of an exchange may use the larger two-fragment form
and whether path probes use `Punch2`: only toward a peer whose `client_version` parses as a
release at least `v0.5.8` (`peerSince`, `client/daemon/apply.go:94-105,336-347`; 06, 07). An
unknown version, `dev`, any string that is not a release, and a bare entry get the older
forms. **Changed in v0.5.5:** `client_version` no longer selects an exchange. Up to
v0.5.4 a peer shown on a release below `v0.2.0` got the v1 exchange (v0.2.1 – v0.5.3 also
gave it to every value that was neither `dev` nor a release at least `v0.2.0`); since v0.5.5
there is only one exchange, and such a peer is offered that one (with unauthenticated Inits
up to v0.5.7, authenticated ones since v0.5.8), which a client of that age cannot answer
(06 §10.2). A client MUST NOT speak v1 with any peer, whatever the map says (06 §3.5).

### 12.3 Relays and tickets

With a valid, non-quarantined map, `relays`, `tickets` and (since v0.5.8) `relay_tickets`
are passed to the relay manager (07); otherwise it is given none
(`client/daemon/apply.go:378-386`). **New in v0.3.0:** when
connecting to a relay over TLS, after the normal chain and name checks, the client MUST
refuse the relay's certificate if its serial (lowercase hex) is in the current map's
`revoked_serials` (`client/daemon/wiring.go:259`, `client/relaynet/relaynet.go:516-520`).
Relay deliveries whose source key is not a current peer are dropped (07).

**New in v0.5.8** (`client/relaynet/relaynet.go:238-300,1233-1242`): the client registers at
each relay with that relay's bundle from `relay_tickets` when the map has one, else with the
legacy `tickets`; a relay with neither is not used. It sends to a peer through a relay only if
the relay's `serves` is absent or contains the peer's `tranche` (a peer without a tranche, a
bare entry, may go through any relay), and, when the relay acknowledged a registration, only
if the registered bundle names the peer. A relay's `priority` and `serves` steer the choice
only; changing them does not re-register. Up to v0.5.7 every relay was offered for every peer
and every relay was sent the legacy bundle.

### 12.4 Endpoint choice (changed in v0.5.8; `Local.arrange`, `client/relaynet/paths.go:388-469`)

For each peer the client first reduces `peer.endpoints` to its usable candidates
(**new in v0.5.7**, §12.5); "candidate" below means one of those. **Since v0.5.8** it then
puts them in the order they are worth trying from this node and leaves out those that cannot
work from here (upstream finding P3). *Here* is (`client/daemon/apply.go:261-275`):
**Subnets**, this host's LAN prefixes (the up, non-loopback interfaces' prefixes excluding
link-local, loopback, `100.64.0.0/10` and IPv4 `/32`, `localPrefixes`,
`client/daemon/daemon.go:826-848`), and **Public**, the addresses others see this node at:
`self.public_addr` (unmapped) and, on the userspace datapath, the addresses of the mappings
relays echoed. Then, with *private* meaning RFC 1918, ULA or `100.64.0.0/10`, *sameNAT* meaning
some candidate's address is one of Public, and *hasV6* meaning a Subnets address is a
non-private global IPv6 address:

| Candidate address | Placed |
|---|---|
| loopback, link-local, unspecified, multicast | left out |
| not private, IPv4 | *public* group |
| not private, IPv6 | *public* group if hasV6 or the address is on a subnet of this host; else left out |
| private, on a subnet of this host, and (sameNAT or Public is empty) | *first* group |
| private, on a subnet of this host, otherwise | *last* group (the same numbers on another network) |
| private, not on a subnet, sameNAT | *first* group, after those on a subnet |
| private, not on a subnet, not sameNAT | left out |

The result is *first* + *public* + *last*, each group in the map's order (the *first* group
stably sorted so that those on a subnet come first). Path selection walks at most **4** of
them (`maxDirectTries`) and punches toward at most **8** (`maxProbeCands`,
`client/relaynet/paths.go:25-26`); when cutting to 4 leaves out a whole address family, the
fourth place goes to the first candidate of that family (`cut`). Without a known *here*
(before the first map) the candidates are used as listed. The initial WireGuard endpoint is
the currently selected path if any, else the first of the walk, else the relay path
(`Initial`, `client/relaynet/paths.go:471-487`). A peer with no candidate left has an empty
walk and is reached through a relay only. Path walking, relay fallback and punching are in
07. On the kernel datapath an existing peer's endpoint is only overwritten by a new map if it
has had no handshake for 3 min (roaming wins), and since v0.5.7 never with an endpoint that
has a zone or is the unspecified address (`client/datapath/kernel.go:284-295`; 05 §5.5).

**Changed in v0.5.8:** up to v0.5.7 the client chose one `best` candidate (`pickEndpoint`:
behind the same NAT the first private candidate on a local subnet, else the first private
one; otherwise the first that is neither private nor loopback; else the first) and walked
`[best]` + the candidates as listed, cut to 4. For a dual-stack peer behind NAT those four were
often its private and IPv6 addresses, and the public mapping that works from elsewhere was
never tried.

Vectors (`TestCandidateOrder`, `client/relaynet/paths_traffic_test.go:324-384`), candidates
`[192.168.1.10:41820, [2001:db8:1::a]:41820, [2001:db8:1::b]:41820, 192.168.64.1:41820,
203.0.113.5:51000, 203.0.113.5:41820]`:

| Here | Walk |
|---|---|
| Public `198.51.100.9`, Subnets `10.0.0.0/24` | `203.0.113.5:51000`, `203.0.113.5:41820` |
| the same plus subnet `2001:db8:9::1/64` | `[2001:db8:1::a]:41820`, `[2001:db8:1::b]:41820`, `203.0.113.5:51000`, `203.0.113.5:41820` |
| Public `203.0.113.5`, Subnets `192.168.1.77/24` (same NAT) | `192.168.1.10:41820`, `192.168.64.1:41820`, `203.0.113.5:51000`, `203.0.113.5:41820` |
| Public `198.51.100.9`, Subnets `192.168.1.77/24` | `203.0.113.5:51000`, `203.0.113.5:41820`, `192.168.1.10:41820` |
| no Public, Subnets `192.168.1.77/24` | begins with `192.168.1.10:41820` |

### 12.5 Usable endpoints (new in v0.5.7; `usableEndpoints`, `client/daemon/daemon.go:771-792`)

Before a peer's `endpoints` are used for anything, the client walks the list in order and
keeps an entry only if it passes every step:

1. it is a valid address-and-port, its address has **no IPv6 zone**, and its **port is not
   0**; otherwise it is dropped;
2. an IPv4-mapped IPv6 address is **unmapped** (`[::ffff:203.0.113.7]:41820` becomes
   `203.0.113.7:41820`); steps 3–4 and all later use see the unmapped form;
3. the address is not unspecified, multicast, loopback or link-local unicast, and is
   inside none of the map's `mesh_ranges`; otherwise it is dropped;
4. it is not already in the list of kept entries (compared after unmapping); otherwise it
   is dropped.

The order of the kept entries is the map's (the peer's preference, §6.3). The result is
used for the endpoint choice and the direct candidates (§12.4) and for the PQ exchange's
addresses (§12.2); nothing else reads `peer.endpoints`. **Changed in v0.5.8:** the mesh
test in step 3 uses the entries §11.1 kept (`client/daemon/apply.go:231,334`); in v0.5.7 it
used every entry as the map carried it, including entries §11.1 would not route. A map
without the field has no mesh test, but a v0.5.8 client configures no peer from it anyway
(§11.1).

A client MUST tolerate such entries in a map: it skips them, and the rest of the peer's
entry and of the map stays valid. It SHOULD NOT send WireGuard or PQ packets for a peer to
a map endpoint that has a zone, has port 0, or is unspecified, multicast, loopback or
link-local, and it SHOULD NOT use an address inside the map's `mesh_ranges` as an underlay
address: such a packet would be routed into the tunnel it is meant to carry.

These are the tests a coordinator since v0.5.7 applies to reported addresses (§6.1), done again
on the receiving side, where they also cover what the coordinator lets through (the
`public` candidate, IPv4-mapped `mapped` entries) and every map of a coordinator up to
v0.5.6. **Interop note:** clients up to v0.5.6 used `peer.endpoints` as received. One with a
zone then failed the whole peer update on a kernel-datapath node (05 §5.7); one inside the
mesh was given to WireGuard as an endpoint to be reached through the tunnel itself.

Vector (`TestUsableEndpoints`, `client/daemon/failclosed_test.go:67-90`), `mesh_ranges` =
`["10.96.0.0/12"]`, candidates in this order:

| Candidate | Outcome |
|---|---|
| `[2001:db8::1%eth0]:41820` | dropped: zone |
| `[fe80::1]:41820` | dropped: link-local |
| `127.0.0.1:41820` | dropped: loopback |
| `0.0.0.0:41820` | dropped: unspecified |
| `224.0.0.1:41820` | dropped: multicast |
| `10.97.0.3:41820` | dropped: inside the mesh |
| `203.0.113.7:0` | dropped: port 0 |
| `[::ffff:203.0.113.7]:41820` | kept as `203.0.113.7:41820` |
| `203.0.113.7:41820` | dropped: duplicate of the one above |
| `192.168.1.10:41820` | kept |
| `[2001:db8::2]:41820` | kept |
| `""` (the zero value) | dropped: invalid |

Result: `["203.0.113.7:41820", "192.168.1.10:41820", "[2001:db8::2]:41820"]`.

### 12.6 A peer that restarted (new in v0.5.8; `client/daemon/apply.go:305-328,401-412`, `installPSK` and `nudgePeer`, `client/daemon/daemon.go:584-643`)

A node whose daemon started over holds no PQ PSK and no WireGuard session, and toward peers
it may only answer it has no address to start a new exchange from (§5.2). Its peers that may
open connections to it learn of the restart from the map, and re-key the pair themselves.

**Detecting it.** For each peer it configures, the client remembers the last non-empty
`instance` (§5.4) and the last non-empty `client_version` the maps carried. The peer
**started over** when a map carries:

- an `instance` that is non-empty and differs from the one remembered for that peer, or
- a `client_version` that is non-empty and differs from the one remembered for that peer.

A value seen for the first time (nothing remembered yet) says nothing: this node's own
session may be the new one. An empty value changes nothing and is not remembered. The
`client_version` test exists for a peer updated from a client that sent no token: its first
token alone would say nothing, but its version changed. It applies to every configured peer
that carries a version, also to a full reply-only entry (which has no `instance`). The memory
is per session and per WireGuard key; a peer that leaves the map is forgotten, so its return
is "seen for the first time".

**Re-keying it.** For each peer that started over, after the map is applied, the client logs
`a peer's daemon started over; replacing the PSK with it`, marks the peer, and asks the PQ
exchange to run a new exchange with it at once instead of at the next rotation (up to two
minutes away). When the resulting PSK is installed for a marked peer (whichever side's
exchange produced it), the client:

1. installs it with a WireGuard re-key, as for a rotation;
2. on the kernel datapath, drops the peer's WireGuard sessions (the kernel would otherwise
   keep sending into a session the peer no longer has, until its own re-key); if that fails,
   the map is applied again at once;
3. sends **one UDP datagram with the single byte `0x00` to the peer's `mesh_ip4`, port 9**
   (discard), through the tunnel, so that its WireGuard has a packet for the peer and
   handshakes now. Nothing listens on that port; the peer's filter drops the datagram unless
   its policy admits UDP 9 from this node. Without it, a connection on which only the
   restarted peer has something to say would wait until this node spoke.

A client SHOULD do the same: without it, a pair in which the restarted node may only answer
has no tunnel until the other side's next rotation. A client that sends `instance` MUST
expect its peers to do this to it: an unsolicited PQ exchange right after its start and a
datagram to its UDP port 9.

**Interop note (mixed versions):** a v0.5.7 client sends no token and ignores `instance`
in maps. Its restart is therefore told to nobody, which is why its pairs keep full entries
(§5.2): it starts the exchange itself, as before. With `-withhold-from-old-clients` set while
v0.5.7 nodes remain, a v0.5.7 node that may only answer a peer can be without a tunnel to it
for minutes after either restarts.

## 13. Inbound packet filter

### 13.1 Normative semantics (both datapaths)

Applies to packets **arriving from the mesh** (decrypted, on the mesh interface).
Outbound traffic is not filtered, with one exception since v0.5.6: what a node sends on a
connection it has cut (rule 6). Rule 9 concerns the host's other interfaces.

1. **Destination check (new in v0.3.0, finding #22).** A *new* connection MUST be admitted
   only if the packet's destination is the node's own mesh address (the `self.mesh_ip4` it
   has assigned; v0.5.8 assigns no IPv6 address, §11). Packets to any other address — other
   addresses of the host, containers or anything the host would forward to — MUST NOT open
   a connection, and nothing new arriving on the mesh interface may be forwarded (there are
   no subnet routes). (Datapath differences for packets of existing connections: §13.3.)
2. A packet belonging to a connection that this node opened, or that was already
   admitted and not revoked (rule 6), MUST pass (stateful connection tracking).
3. Otherwise it is a *new* connection; it MUST pass only if some inbound rule has a
   `sources` prefix containing the packet's source address **and** a `ports` range with
   the packet's protocol (`tcp`/`udp`) containing its destination port.
4. ICMP/ICMPv6 echo requests MUST pass from any source that has at least one inbound rule
   (any ports).
5. Everything else MUST be dropped silently.
6. **Revocation (new in v0.3.0, finding #23).** When the inbound rules change, every
   tracked connection that a *peer* opened and that the new rules would not admit as new
   (rule 3/4, judged on its source address, protocol and destination port) MUST be cut:
   its further packets are dropped. Connections *this node* opened MUST NOT be cut. (v0.2.1
   kept all established connections until they idled out.) **Stated since v0.5.6:** a cut
   connection MUST stay cut for as long as either end keeps sending on it. In particular
   what this node itself still sends on it (a retransmission, a keepalive, a UDP service's
   reply) MUST NOT bring it back, neither as the old connection nor as a new one that this
   node appears to have opened and whose answers then pass under rule 2; a client SHOULD
   drop those outgoing packets too. Up to v0.5.5 the kernel datapath did not meet this
   (§13.3).
7. When the node's mesh address changes, tracked connections to the old address MUST be
   cut.
8. Until the mesh address is set and the first map is applied, and whenever the applied
   rule list is empty, no new inbound connection is admitted. The closed map a node applies
   when it fails closed has an empty rule list (§10.2), so this rule and rule 6 then hold
   for every peer.
9. **The mesh address answers only on the mesh interface (since v0.5.6).** Rules 1–8 judge
   what arrives from the mesh. A client MUST NOT let a packet addressed to its mesh address
   in through any other interface of the host, where the host's network stack would
   otherwise accept it (Linux does, for any local address on any interface): a host on the
   same link as another interface would reach the mesh address with no rule applied. The
   host's own connections to its mesh address (loopback) are not concerned. Since v0.5.6
   upstream enforces this on Linux, on both datapaths (§13.3); see there for what it does on
   failure and on macOS.

**ICMP under rules 2, 4 and 5 (stated in v0.5.4; the userspace datapath did not meet it
before, see the note below).** An echo request a node sends opens a connection to which
only the echo reply with the same identifier, from the address the request was sent to,
belongs. An echo reply or an ICMP error that a node sends (such as the port-unreachable the
OS sends by itself) opens nothing: a client MUST NOT admit any inbound ICMP on account of
one. An echo request from a peer is always judged by rule 4, whatever this node has sent to
that peer. An ICMP error (destination unreachable, packet too big, time exceeded, parameter
problem) MAY pass only as part of a connection the node has with the error's sender
(userspace: §13.2; kernel: conntrack `related`, §13.3). Any other ICMP falls under rule 5.
The datapaths differ in what else they let through: the kernel datapath accepts every ICMP
type from a source that has a rule and whatever conntrack counts as established or related,
the userspace datapath nothing more (§13.3).

**Connections across a daemon restart (userspace: new in v0.5.4, §13.4).** A client MAY keep
its connection tracking when its daemon restarts and MAY lose it (v0.5.3 and earlier lose it
on the userspace datapath). If it keeps it, then after the restart a connection a peer
opened MUST NOT pass anything until it has been judged against the rules of the map then
applied, the way rule 6 judges it when the rules change; a connection to an address that is
no longer the node's mesh address MUST be dropped (rule 7); and the restart MUST NOT extend
any connection's lifetime.

Source spoofing is prevented by WireGuard `AllowedIPs` (a peer can only originate
packets from its own mesh addresses).

v0.5.7 changed nothing in the filter itself; packets to mesh addresses the node has no peer
for reach the mesh interface and are dropped there (§10.2; 05 §5.4). **v0.5.8** changes, all
receiving-side and invisible on the wire:

- *userspace datapath:* a TCP connection that has seen packets both ways may be idle for
  **24 h** (15 min before), and a closing connection lives 30 s past each packet this node
  sends (§13.2); this node's own packets on a revoked (cut) connection are now dropped before
  they reach WireGuard, as rule 6 asks (upstream finding #61);
- *kernel datapath:* the nftables table is replaced only when its contents change or another
  program changed the ruleset, and conntrack entries from a peer source new to this daemon
  process (for example after a restart) are judged against the rules like a rule change
  (§13.3).

**Interop note (mixed versions):** the filter is destination-side, so these rules bind only
the receiving node. In a mesh with v0.2.x nodes, revocation (rule 6) and the destination
check (rule 1) protect only nodes since v0.3.0; connections into a v0.2.x node survive a policy
change until they idle out, and on a v0.2.x kernel node new connections from permitted
sources are still forwarded.

**Interop note (ICMP on userspace nodes up to v0.5.3):** there, every ICMP or ICMPv6 packet
the node sent, of any type, opened a flow keyed only by bytes 4–5 of the ICMP header, and
for the next 30 s (longer while the node kept sending) any ICMP type from that peer carrying
the same two bytes passed. After a ping, or after a port-unreachable the OS sent by itself
(bytes 4–5 zero), a peer with no inbound rule could therefore send the node echo requests,
timestamp requests and forged ICMP errors (upstream commit 8b81fbe). v0.5.4 closed this
(§13.2). The kernel datapath does not use this code; its tracking is the kernel's conntrack
(§13.3). Like everything in this section it is decided by the receiving node alone: a peer
cannot tell from the map which behaviour a node has, and a client MUST NOT rely on that
window to get ICMP into a node.

### 13.2 Userspace datapath (macOS; Linux behind NAT or TUN fallback) (`client/filter/filter.go`)

- Hook: every packet the OS sends into the tunnel is recorded and, **since v0.5.8**, judged
  as it is read from the TUN (`OutboundAllowed`, `client/filter/outbound.go:6-21`): a packet on
  a tuple whose peer-opened flow is revoked is dropped there, before WireGuard has it (it
  still keeps the tombstone alive). Every decrypted packet is checked (`Inbound`) before it is
  written to the TUN (`client/datapath/userspace.go:46-73`). Up to v0.5.7 outbound packets
  were only recorded and the device ignored the verdict, so a server on the node kept sending
  to a peer whose connection the rules had cut. The datapath passes the mesh address to the
  filter on `SetAddress` (`client/datapath/userspace.go:126-134`); a new filter admits
  nothing until it has a local address, and nothing new until it also has rules
  (`client/filter/filter.go:104-107`). Since v0.5.4 a filter may start with the flows of the
  previous daemon process (§13.4); the same two conditions hold for them.
- **Destination:** any inbound packet whose destination is not the local address is
  dropped — including packets that would match an existing flow
  (`client/filter/filter.go:392-395`). `SetLocal` removes every flow whose local address is
  no longer local (`client/filter/filter.go:123-135`).
- Flow key: `(protocol, remote addr:port, local addr:port)`. Each flow records whether the
  remote side opened it (*inbound*). **Changed in v0.5.4** for ICMP/ICMPv6: only echo
  requests and echo replies have a flow, and the 16-bit echo identifier (bytes 4–5 of the
  ICMP header) stands in the port slot of **the side that sent the request**, the other
  port being 0. A ping from a peer with identifier `x` is the flow `(icmp, peer:x, self:0)`
  and a ping to that peer with the same identifier is `(icmp, peer:0, self:x)`: two flows,
  each admitting only its own direction (`client/filter/filter.go:293-319`). (Up to v0.5.3
  the identifier stood in for both ports, for every ICMP type.)
- **Lifetimes** (`client/filter/filter.go:44-61,324-341,548-554`; **changed in v0.5.8**,
  upstream finding P5): a flow expires a fixed time after the last packet **this node** sent
  on it (and after the admitting packet for a peer-opened flow); packets from the remote side
  never extend a flow. The time (`lifetime`) is: UDP **2 min**; ICMP **30 s**; TCP **30 s**
  once *closing*; TCP **24 h** once packets were seen in **both directions** (*established*)
  and the flow is not revoked; other TCP **15 min**. A packet from the remote side marks the
  flow as having seen that direction without extending it; the next packet this node sends
  gives it the long lifetime. A RST in either direction ends the flow at once (the RST itself
  passes inbound). A FIN from the remote side marks the flow *closing* and sets its expiry to
  30 s from then; a FIN this node sends marks it *closing*; every later packet this node sends
  extends a closing flow by 30 s. A SYN without ACK this node sends on a tuple it used before
  clears *closing* and the remote direction (a new connection, not yet answered).
  Up to v0.5.7 every TCP flow had **15 min**, so an idle ssh or database connection through
  the userspace datapath was cut after 15 silent minutes and could not come back (this node's
  next packet is no SYN, the peer's matches no flow); and the first FIN set a 30 s expiry that
  nothing extended.
- **Outbound tracking** (`client/filter/filter.go:344-386`): an outbound TCP packet starts
  a flow only if it is a SYN without ACK or FIN (a reply to a dropped inbound packet must
  not open a hole); a UDP datagram starts a flow. **Changed in v0.5.4:** of ICMP, only an
  echo request (type 8 / ICMPv6 128) starts a flow; an echo reply this node sends extends
  the flow of the ping it answers and starts none; ICMP errors and every other ICMP type
  this node sends start and extend nothing. (Up to v0.5.3 ICMP packets of any type started
  a flow.)
- **New inbound:** TCP requires SYN set and ACK, RST and FIN clear; a packet with no flow
  that is not such an opening is dropped. UDP datagrams matching a rule create a flow (so
  the reply direction and further datagrams pass). ICMP: only echo request (type 8 /
  ICMPv6 128) is admitted as new, from a source with any rule; it creates an inbound flow,
  on which that peer's further echo requests with the same identifier pass.
- **ICMP since v0.5.4** (`client/filter/filter.go:256-282,307-309,318-320,349-376,409-417`):
  - *Echo reply* (type 0 / ICMPv6 129): passes only on a live flow that this node opened
    with an echo request to that address with that identifier. A reply with no flow, on a
    peer-opened flow or on a revoked one is dropped; so a peer that may ping this node gets
    no unsolicited echo replies in by pinging.
  - *Echo request on a flow this node opened:* the two keys coincide only when both sides
    use identifier 0. The request is then judged against the rules as new (rule 4) and
    passed or dropped; the flow is left as it is. (In the reverse order, a ping this node
    sends with identifier 0 while a peer-opened identifier-0 flow from that peer is live
    reuses that flow, and its replies are dropped.)
  - *ICMP errors:* IPv4 types 3 (destination unreachable, which includes fragmentation
    needed), 11 (time exceeded) and 12 (parameter problem); ICMPv6 types 1–4 (destination
    unreachable, packet too big, time exceeded, parameter problem). The packet quoted in
    the error starts 8 bytes into the ICMP message and is parsed like any packet, except
    that of a quoted TCP header only the first 4 bytes (the ports) are required; a quoted
    UDP header needs 8 bytes, a quoted ICMP message 8 bytes and must be an echo request or
    reply, and a quoted non-first IPv4 fragment or any other protocol does not parse. The
    error passes only if all of these hold: its own destination is the local address; the
    quoted packet parses; the quoted **destination address equals the error's source
    address**; the quoted **source address is the local address**; and a live flow that is
    not revoked exists for (quoted protocol, remote = quoted destination, local = quoted
    source). The flow may be one either side opened. An error creates, extends and ends no
    flow: a TCP flow is not torn down by one. (Up to v0.5.3 errors from mesh peers were
    dropped, unless bytes 4–5 happened to match a flow as in §13.1's note.)
  - *Everything else* (timestamp, information and address-mask messages, redirects,
    router and neighbour discovery, multicast listener messages, …) is dropped inbound and
    ignored outbound.
- **Re-check on a tracked tuple:** a TCP SYN (without ACK) on a tuple that has a
  peer-opened flow is judged against the rules as a new connection; if denied, the flow is
  removed and the SYN dropped (`client/filter/filter.go:424-436`).
- **Revocation** (`client/filter/filter.go:109-121`): on every `SetRules`, each peer-opened
  flow is re-judged with the new rules and marked *revoked* if they no longer admit it
  (and un-marked if they do again). A revoked flow is a tombstone: it passes nothing
  inbound except a fresh, allowed opening; this node's packets on the tuple keep the
  tombstone alive (so a local server still answering cannot re-open it as an outbound
  flow) but pass nothing back. Flows this node opened are never revoked.
- **Table limits** (`client/filter/filter.go:62-65,506-541`): at most **4096** flows per
  remote address (65 536 / 16); a new flow for a remote address at its cap evicts that
  address's least recently used flow (LRU order = last packet *this node* sent, or
  creation). Whole table at most **65 536** flows: when full, expired entries are collected
  (at most once per second); if still full, the least recently used flow of the remote
  address holding the most flows is evicted. (v0.2.1 evicted arbitrary entries down to
  49 152.)
- Parsing: IPv4 (IHL honoured) and IPv6 (fixed 40-byte header; **extension headers are not
  followed**, so such packets are dropped). IPv4 non-first fragments are **dropped**
  (no transport header). Protocols other than TCP, UDP, ICMP, ICMPv6 are dropped.
  Truncated headers are dropped.

Vectors (`client/filter/filter_test.go`; rule: source `10.96.0.2/32` (core), ports `tcp 22`,
`udp 53`; self `10.97.0.2`; edge `10.98.0.2` has no rule):

- New connections: core SYN →22 pass; core ACK on that flow pass; core SYN →80 drop; core
  UDP →53 pass; edge SYN →22 drop; edge bare ACK drop; core echo request pass; edge echo
  request drop; unsolicited echo reply drop; garbage drop.
- ICMP (new in v0.5.4, `TestICMPOnlyAnswersWhatWasSent`, `filter_test.go:438-508`; all IPv4):
  we send UDP to edge:53 from port 40000 and edge's reply passes; we then send edge a
  destination-unreachable (type 3 code 3, bytes 4–7 zero) quoting that reply: an echo
  request, an echo reply and a timestamp request (type 13) from edge with identifier 0 all
  drop. An error from edge quoting our UDP packet 40000→53 passes; the same quoting source
  port 40001 drops; the same from core (quoting the packet to edge) drops; an error quoting
  nothing drops. After our echo request to edge with identifier 7: edge's reply 7 passes,
  reply 8 drops, an echo request 7 from edge drops, a timestamp request 7 drops. After our
  echo request to edge with identifier 0, an echo request 0 from edge drops. core (has a
  rule) echo request 9 passes; after our reply 9, an echo reply 9 from core drops and a
  second request 9 passes. After we send edge an echo reply 11 without a tracked request,
  an echo request 11 from edge drops.
- Replies: after we send SYN to edge:443 from port 50000, edge's SYN-ACK to 50000 passes,
  to 50001 drops; after our echo id 42, reply id 42 passes, id 43 drops; UDP replies pass;
  an expired UDP flow (2 min + 1 s) drops.
- Revocation: with core's TCP/22 and UDP/53 flows open and our own TCP flow to core:443,
  clearing the rules drops core's next ACK on the SSH flow and its next UDP datagram, drops
  a new core SYN, and still passes core's SYN-ACK on our flow; our replies on the revoked
  tuples don't re-open them; restoring the rules lets the UDP tuple pass again.
- Destination: before `SetLocal` a core SYN →22 drops; a SYN, UDP datagram or echo request
  from core to `172.17.0.2` drops, as does a reply-shaped UDP packet to it; after the
  address changes to `10.97.0.9`, a reply on our flow to the old address drops.
- TCP lifecycle: a flow ends on RST (either side); after FIN both ways the final ACK passes
  and the flow is gone 30 s + 1 s after this node's last packet; a peer sending ACKs every
  1.5 min (no local packets) on a flow that was never answered loses it after 15 min, while
  local packets keep it; since v0.5.8 a connection answered both ways stays for 24 h of
  silence; a local mid-stream ACK opens nothing.
- A SYN on a tracked tuple after the rules dropped tcp/22 is refused.
- Eviction: one remote address flooding the table holds at most 4096 flows and evicts only
  its own (oldest first); on a full table a new remote address is admitted.
- A non-first fragment drops.
- Restart (new in v0.5.4, §13.4): `TestSaveRestore` and `TestRestoreKeepsExpiry`
  (`filter_test.go:327-425`), listed there.

### 13.3 Kernel datapath (Linux) (`client/datapath/kernel.go:138-176,414-554`, `client/netlink/nftables.go:177-235,607-775`, `client/netlink/conntrack.go:133-212`)

An nftables `inet` table named `subspace` is replaced atomically (one transaction:
add/delete/add table) when the mesh address or the rules change. **Changed in v0.5.8**
(`applyLocked`, `client/datapath/kernel.go:479-508`): the table is installed only when its
specification differs from the one this process installed last **or** the kernel's ruleset
generation is not the one this process's last commit produced (another program changed some
table, e.g. flushed the ruleset); a generation that cannot be read, or that moved by more
than one across the commit, makes the next call install again. Up to v0.5.7 every map
replaced the table. **Changed in v0.5.6:** the `output` chain, the first rule of `mesh` and
the second rule of `input` are new (up to v0.5.5 the table had four chains: `input` with its
jump only, `forward`, `mesh` without the mark rule, `allow`).

```
table inet subspace {
  set r<i>4 { type ipv4_addr; flags interval; elements = { <IPv4 sources of rule i> } }
  set r<i>6 { type ipv6_addr; flags interval; elements = { <IPv6 sources of rule i> } }
  chain input   { type filter hook input   priority 0; policy accept;
                  iifname "<if>" jump mesh
                  iifname != "<if>" iifname != "lo" ip daddr <mesh_ip4> counter drop
                                              (one rule per local address; none before SetAddress) }
  chain output  { type filter hook output  priority 0; policy accept;
                  oifname "<if>" ct mark & 0x40000000 != 0x00000000 counter drop }
  chain forward { type filter hook forward priority 0; policy accept;
                  iifname "<if>" ct state established,related accept
                  iifname "<if>" counter drop }
  chain mesh {
    ct mark & 0x40000000 != 0x00000000 counter drop
    ct state established,related accept
    ct state invalid drop
    ip daddr <mesh_ip4> jump allow            (one rule per local address; none before SetAddress)
    counter drop
  }
  chain allow {
    # per rule i, per address family with sources:
    ip|ip6 saddr @r<i>4|6 meta l4proto tcp  tcp dport { <tcp ranges> } accept   (if any tcp ranges)
    ip|ip6 saddr @r<i>4|6 meta l4proto udp  udp dport { <udp ranges> } accept   (if any udp ranges)
    ip  saddr @r<i>4 meta l4proto icmp   accept
    ip6 saddr @r<i>6 meta l4proto ipv6-icmp accept
  }
}
```

(A single port compiles to an equality match; any other port list, including `1-65535`, to
an anonymous interval set. Only `0-65535` would compile to no port match, and map ranges
never include port 0.) Before the first map the table is installed with no allow rules and
no local address, so nothing new is admitted. `<if>` is `subspace0`; the daemon sets
priority 0, which `nft` prints as `filter`.

The three base chains and `mesh` as `nft list table` prints them, from upstream's
integration test, which applies the same compiler to a table `subspace_test` with interface
`nltest0` and local addresses `10.253.0.1` and `fd00:253::1`
(`TestIntegrationNFTables`, `client/netlink/integration_linux_test.go:599-616`; the listing
is that test's output on Linux 7.0.12 with nftables 1.1.6, where it was run for this
contract and passes):

```
	chain mesh {
		ct mark & 0x40000000 != 0x00000000 counter packets 0 bytes 0 drop
		ct state established,related accept
		ct state invalid drop
		ip daddr 10.253.0.1 jump allow
		ip6 daddr fd00:253::1 jump allow
		counter packets 0 bytes 0 drop
	}

	chain input {
		type filter hook input priority filter; policy accept;
		iifname "nltest0" jump mesh
		iifname != "nltest0" iifname != "lo" ip daddr 10.253.0.1 counter packets 0 bytes 0 drop
		iifname != "nltest0" iifname != "lo" ip6 daddr fd00:253::1 counter packets 0 bytes 0 drop
	}

	chain output {
		type filter hook output priority filter; policy accept;
		oifname "nltest0" ct mark & 0x40000000 != 0x00000000 counter packets 0 bytes 0 drop
	}

	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "nltest0" ct state established,related accept
		iifname "nltest0" counter packets 0 bytes 0 drop
	}
```

That table holds 5 chains and, with its two local addresses and four allow rules, 16 rules
(`integration_linux_test.go:630`). The request batch is: sets, chains `mesh`, `allow`,
`input`, `output`, `forward`, then the rules of `mesh`, `allow`, `input` (jump, then the
drops), `output` and `forward` (`TestApplyTableBatch`, `client/netlink/nl_test.go:523-537`).

**Conntrack revocation (rule 6; changed in v0.5.6 and v0.5.8):** when `SetInbound` is called with rules
that differ from the previous call (deep equality) **or**, since v0.5.8, after `SetPeers`
configured a peer source prefix this daemon process had not configured before (so after a
restart conntrack's entries from before it are judged too), the client dumps the conntrack table
(all families, current network namespace) and selects every entry whose original direction
is *from* an address inside a prefix that some peer has had as `AllowedIPs` in this daemon
session (and not the node's own address), *to* the mesh address, and which the new rules
would not admit (same predicate as the userspace filter, `filter.Allows`: ICMP/ICMPv6 from
any source with a rule; TCP/UDP by destination port). On a mesh address change the same dump
selects entries from mesh sources to the old address. Entries this node originated are never
selected. What is done to a selected entry changed:

- **Since v0.5.6 the client marks it** (`flushLocked`, `client/datapath/kernel.go:443-477`; `MarkConntrack`,
  `client/netlink/conntrack.go:164-212`): it sets conntrack mark bit 30 (`CutMark` =
  `1 << 30` = `0x40000000`, `client/netlink/nftables.go:220-221`) with a ctnetlink update of
  the existing entry (`IPCTNL_MSG_CT_NEW` without `NLM_F_CREATE`, original tuple and zone as
  dumped, `CTA_MARK` and `CTA_MARK_MASK` both `0x40000000`). With the mask the kernel
  changes only that bit; "kernels that ignore the mask set the mark to bits", says the
  source. An entry that vanished meanwhile (`ENOENT`) is skipped. The table then drops the
  connection's packets where they come in (first rule of `mesh`, before the
  `established,related` accept) and where this node sends them (`output`), so nothing
  passes in either direction. The entry is not deleted and the client never clears the bit: it
  lives, and stays cut, for as long as either end keeps sending, also when a later map
  allows the port again. A connection the peer opens anew (another source port) has its own
  entry and is judged afresh (`TestIntegrationNFTablesCutAndGuard`,
  `client/netlink/integration_linux_test.go:896-1097`).
- **Fallback:** if marking fails for any other reason (the source names kernels with "no
  conntrack marks"), the client logs `marking cut connections failed; deleting their conntrack entries
  instead` and deletes every selected entry (`DeleteConntrack`,
  `client/netlink/conntrack.go:133-162`).
- **v0.3.0 – v0.5.5 always deleted.** **Interop note:** that cut a connection only until this
  node's own next packet on it. By upstream's account "the node's own next packet on it (a
  retransmission, a keepalive, a UDP server's reply) re-created the entry as a connection
  this node opened, the peer's packets were then 'replies', and later cuts skipped it"
  (commit f2728aa). Kernel-datapath nodes of those versions, and a node since v0.5.6
  on the fallback, therefore do not meet rule 6 for a connection whose local end keeps
  sending.

When at least one entry was marked or deleted the client logs `cut connections the inbound
policy no longer allows` with the count. Errors of the address-change flush are ignored;
errors of the rule-change flush fail the filter configuration step of applying the map (the
nftables table is already in place), which since v0.5.8 is retried (2 s doubling to
5 min) and, until it succeeds, keeps the cut owed: the next call does it even with the same
rules (`client/datapath/kernel.go:416-441`).

*(Informative.)* The mark is a bit of the kernel's one conntrack mark per connection, which
other software on the host may also use: a ruleset that sets bit 30 on a mesh connection,
or rewrites the whole mark, would cut or revive it. v0.5.8 has no setting for the bit.

**The mesh address on other interfaces (rule 9; since v0.5.6).** Linux accepts a packet for
any local address on any interface, so a host on the same link as another interface of the
node could reach the mesh address (the managed sshd, anything bound to it) without passing
`mesh`. The second rule of `input` drops every packet addressed to the mesh address that
arrives on an interface other than the mesh interface and `lo`, in any conntrack state, and
counts it. `lo` stays open because the host's own connections to its mesh address travel
over it. Informative consequences of the rule as built: it covers the current mesh address
only, not a previous one left on the interface (05 §5.2); and bridges count as other
interfaces, so containers or VMs on the host that reach the host's mesh address through one
are dropped as well.

**Userspace datapath on Linux: the guard-only table (since v0.5.6;**
`client/datapath/kernel.go:73-136`, `client/netlink/nftables.go:230-234,612-616,753-775`**).**
The userspace filter sees only what comes through the TUN, so on Linux this datapath now
installs a table of the same name with the guard and nothing else, each time the mesh
address is set, and deletes it when the datapath closes:

```
table inet subspace {
  chain input { type filter hook input priority 0; policy accept;
                iifname != "<if>" iifname != "lo" ip daddr <mesh_ip4> counter drop }
}
```

It has no `mesh`, `allow`, `output` or `forward` chain, no sets and no jump: everything that
arrives through the TUN is judged by the userspace filter (§13.2). It is best effort: if the
table cannot be installed (a kernel without nf_tables, for example) the daemon logs `could not shield the
mesh address from other interfaces (nftables); hosts on the same link as another interface
can reach it unfiltered` and runs without it; since v0.5.8 the failure is also shown in status
(`guard_error`) and, on Linux, the managed sshd is not started while the guard is missing
(09). On the kernel datapath the same failure fails `SetAddress`. macOS, the other userspace
platform, installs nothing (`client/datapath/darwin.go:21-100`); see §15.

**What is normative here.** Rule 6 (a cut connection passes nothing in either direction,
whatever this node itself sends on it) and rule 9 (the mesh address is not reachable around
the filter) bind a client; the table layout, the names, the mark bit, the counters and the
`lo` exception are how v0.5.6 to v0.5.8 do it on Linux. A client that tracks connections itself, as
the userspace filter does, needs no mark.

**Interop notes — userspace vs kernel differences (both are v0.5.8 behaviour):**

| Aspect | userspace | kernel (nftables + conntrack) |
|---|---|---|
| ICMP from a source with a rule | echo request only | **all** ICMP/ICMPv6 types |
| ICMP errors related to our flows | accepted only when they quote a packet sent to the error's sender on a live, unrevoked flow (§13.2; dropped up to v0.5.3) | accepted (`related`) |
| ICMP this node sends | only an echo request opens a flow, and only the matching echo reply returns on it (up to v0.5.3: any ICMP sent admitted any ICMP type with the same bytes 4–5 for 30 s) | kernel conntrack |
| New TCP without SYN | dropped (also SYN+ACK, SYN+FIN, SYN+RST) | accepted if it matches a rule (conntrack "new"; depends on `nf_conntrack_tcp_loose`) |
| IPv4 fragments | non-first fragments dropped | reassembled by conntrack, accepted |
| IPv6 extension headers | dropped | handled by the kernel |
| Flow timeouts | TCP 24 h once answered both ways (since v0.5.8; 15 min before), 15 min unanswered; UDP 2 min; ICMP 30 s; extended only by this node's packets; after a FIN 30 s past this node's last packet; RST ends | kernel conntrack defaults (packets in both directions refresh) |
| Packets of existing connections to a non-local address | dropped | accepted (`established,related` precedes the destination check; forwarded replies to connections the host forwarded out, e.g. from containers, pass) |
| New connections to a non-local address / forwarded | dropped | dropped (input: no jump to `allow`; forward: `counter drop`) |
| Host ports published by Docker (DNAT to a container) | reachable if a rule allows the port (the filter sees the mesh address before the host's DNAT; no subspace forward chain) | **not reachable** (DNAT'd packets traverse `forward`, where new connections are dropped) |
| Revocation on rule change | every `SetRules`; revoked flows kept as tombstones; this node's packets on them dropped (since v0.5.8) | when the rules differ or a new peer source appears (since v0.5.8); conntrack entries marked (mark bit 30) and dropped in both directions, kept while either end sends (since v0.5.6; up to v0.5.5, and as the fallback, deleted, which holds only until this node's next packet on the connection) |
| Packets to the mesh address arriving on another interface | Linux: dropped by a guard-only `subspace` table, best effort (since v0.5.6; not filtered up to v0.5.5). macOS: no rule | dropped by the table's `input` chain (since v0.5.6; not filtered up to v0.5.5) |
| nftables table `subspace` | Linux: one chain, `input`, with the guard (since v0.5.6; none up to v0.5.5). macOS: none | five chains (since v0.5.6; four up to v0.5.5) |
| Flow table limits | 4096 per remote address, 65 536 total, LRU eviction | kernel `nf_conntrack_max` |
| Daemon restart | flow table saved to `flows.json` and taken over by the next process within 2 min, peer-opened flows shut until the rules have judged them (§13.4; lost up to v0.5.3) | nothing saved: per upstream, conntrack outlives the daemon (`client/datapath/datapath.go:166-170`); unchanged in v0.5.4 |

docs/spec.md §4 says both implementations enforce identical rules; v0.5.8 differs as
above. The allow/deny decision for a TCP SYN, a UDP datagram or an echo request **to the
mesh address** is identical, as is the revocation outcome for peer-opened TCP/UDP
connections (on the kernel datapath since v0.5.6 also while this node keeps sending on
them, unless it had to fall back to deleting).

### 13.4 Flow table across a daemon restart (userspace datapath; new in v0.5.4)

Up to v0.5.3 the userspace filter's flow table died with the daemon process, so a restart
(an update re-executes the daemon, 10 §6) cut the established TCP connections through the
tunnel: afterwards their packets belonged to no flow and were not connection openings, in
either direction (§13.2; upstream's account names the connections into the node,
`client/filter/filter.go:163-166`). Since v0.5.4 the table is saved when the datapath closes
and the next daemon process takes it over.

The requirements on what a restored table may admit are in §13.1. Everything else here is
**informative**: the file is private to one host's daemon, no other component reads it, and
a replacement client MAY keep connections across a restart some other way or not at all. A
replacement that takes over a state directory (12 §12.5.1) need not read the file and may
delete it.

- **File:** `flows.json` in the daemon's state directory (`client/daemon/daemon.go:410-412`),
  mode 0600, written in one `os.WriteFile` call (no temporary file, no rename, no fsync).
- **Written** every time a userspace datapath is closed, after the WireGuard device and the
  TUN are closed (`client/datapath/userspace.go:189-199`): when the daemon exits on SIGINT
  or SIGTERM, on `reexec` (the restart `subspace update` asks for), on `down` and `logout`,
  and when a tunnel start fails after the datapath was opened. A write error is only logged
  (`saving the filter's connections for the next run`).
- **Removed** by `down` and by `logout`, right after the tunnel is stopped, on either
  datapath: a tunnel taken down on purpose carries nothing over
  (`client/daemon/daemon.go:1153-1188`). So the file outlives the process only across a
  daemon exit or a `reexec`.
- **Read** once, when a userspace datapath is opened, after the TUN device and before the
  UDP socket, and **deleted as soon as it has been read**, whatever it holds
  (`client/datapath/userspace.go:86-94`). The kernel datapath neither reads nor writes it;
  a file left by a userspace run then stays until the next `down`, `logout` or userspace
  start. When at least one flow is taken over the daemon logs
  `carried over the filter's connections from the previous run` with `flows=<n>`.
- **Content** (`client/filter/filter.go:137-183`): one compact JSON object,

  ```
  {"at":"<time>","flows":[{"proto":6,"remote":"10.96.0.2:40000","local":"10.97.0.2:22","exp":"<time>","inbound":true,"closing":true,"est":true,"until":"<time>"}, …]}
  ```

  `at` is when the table was saved and `exp` the flow's expiry, both as Go `time.Time` JSON
  (RFC 3339 with fractional seconds and the zone offset of the daemon's local time);
  `proto` is the IP protocol number (1, 6, 17 or 58); `remote` and `local` are `addr:port`
  strings (`[addr]:port` for IPv6), with the echo identifier in the port slot for ICMP as
  in §13.2; `inbound` (the remote side opened it) and `closing` (a FIN was seen) are
  omitted when false. **New in v0.5.8:** `est` (packets were seen both ways, omitted when
  false) and `until` (omitted when zero): when a flow's expiry is more than 15 min away (an
  established TCP flow), `exp` is written as now + 15 min and the real expiry as `until`, so
  that a v0.5.7 daemon taking the file over after a rollback, which refuses an `exp` further
  than 15 min, still takes the flow. Flows already expired are left out; `flows` is `[]`
  when none remain. Whether a flow was revoked is not saved: only peer-opened flows can be,
  and those come back shut in any case.
- **Ignored as a whole** (`client/filter/filter.go:185-200`, `client/datapath/userspace.go:30-32`)
  when it is not JSON of this shape, when `at` is in the future, or when `at` is more than
  **2 minutes** before the moment it is read (`flowFileMaxAge`; exactly 2 minutes is still
  taken). Nothing else in the file is trusted either:
- **Per flow** (`client/filter/filter.go:201-218`): the flow's expiry is `until` if set,
  else `exp`. A flow is skipped if `remote` or `local` is absent or empty (one that does
  not parse makes the whole file invalid), if its expiry is not in the future, if it is
  further away than the lifetime the flow can have by §13.2 (24 h for an `est` TCP flow that
  is not `closing`, 30 s for a `closing` one, 15 min for other TCP, 2 min for UDP, 30 s for
  anything else; v0.5.7 used 15 min for every TCP flow), or if the same key was already
  taken. A flow that is taken keeps that expiry (restoring does not extend it), its
  `closing` and `est` state, and counts against the per-address and table limits of §13.2
  like a new flow. A file from a daemon before v0.5.8 has no `est`: its flows are
  established again by their next packets.
- **What a restored flow may pass, and when:**
  - Nothing at all passes before the mesh address is set (`SetLocal`, on the first map
    applied): every inbound packet is first checked against the local address. Setting it
    removes every restored flow whose local address is a different one
    (`client/filter/filter.go:126-135`).
  - A flow **this node opened** is live from then on: replies on it pass without any rule,
    as before the restart.
  - A flow **the remote side opened** is restored *revoked* (`client/filter/filter.go:213`):
    it passes nothing until the first `SetRules` judges it against the rules of the map
    being applied, exactly as on a rule change (§13.2 Revocation). If those rules would
    admit it as new it is live again; if not it stays a tombstone. Until then, and
    afterwards for a tombstone, only a fresh opening that the rules allow gets through on
    that tuple, and this node's own packets on it keep the tombstone without opening
    anything.
  - The daemon applies its cached map during start when that map still verifies
    (12 §12.1.2). With its lease still valid, that sets the address and the rules at once.
    With its lease over (or, since v0.5.8, with a key named by hash missing), the closed
    map made from it is applied instead (**changed in v0.5.7**, §10.2): the address is set
    and the rule list is empty, so flows a peer opened
    are judged against no rules and stay shut until a map from the coordinator brings rules
    that admit them (nothing arrives in the meantime, the closed map has no peers). Up to
    v0.5.6 an expired cached map was not applied, and address and rules both waited for the
    first map from the coordinator, as they still do when no cached map verifies.
- **What is not carried over:** WireGuard sessions and PQ PSKs. Every peer starts again
  from a random placeholder PSK (06 §7.6), so traffic on a carried-over connection resumes
  only after a new PQ exchange and WireGuard handshake with that peer, and only if the
  connection's own retransmissions bridge the gap.

Vectors (`client/filter/filter_test.go:327-425`; rules, addresses and clock as in §13.2;
the restore age limit in the tests is 1 minute, the daemon's is 2):

- Saved with a peer-opened flow core:40000 → self:22 and an own flow self:50000 →
  edge:443; restored 2 s later into a new filter: 2 flows taken. Before `SetLocal`, edge's
  ACK on our flow drops. After `SetLocal`, it passes, and core's ACK on its flow still
  drops; after `SetRules` with the rules, core's ACK passes, and an ACK from core port
  40001 (no flow) drops.
- The same table restored with empty rules: after we send an ACK on core's tuple, core's
  ACK still drops; edge's ACK on our flow passes.
- Refused (0 flows): the table read one hour later; a table restored into a filter that
  already has flows; the input `{`.
- A UDP flow saved 10 s before its expiry and restored: 11 s later it is gone (with rules
  that would not admit it as new, core's next datagram drops). A table whose only flow has
  `exp` 24 h ahead yields 0 flows.

Upstream's mesh test checks the outcome end to end on a userspace node whose daemon is
re-executed (`test/mesh/run.sh:122-146`): a TCP connection opened into it before the restart
still delivers data sent 6 s later, and a connection the node closes after a restart is
seen closed by the other side.

## 14. Mesh DNS

### 14.1 Stub resolver (`client/meshdns/meshdns.go`, `core/dns/dns.go`)

The daemon runs a DNS stub on UDP and, **new in v0.5.0**, TCP (2-byte length-prefixed
messages, several per connection, 10 s idle timeout; `client/meshdns/meshdns.go:335-374`).
**Changed in v0.5.8** (upstream finding #64; `AddListener`, `client/meshdns/meshdns.go:137-173`):
on each address the stub listens on UDP **and** TCP or on neither: if the TCP port cannot be
bound the address is refused, and the daemon installs no DNS hook for it and tries again
later (§14.2). Up to v0.5.7 a TCP listener that couldn't be bound was logged and skipped, and
a local user holding that TCP port would have answered the clients that retry over TCP.
**Also since v0.5.8:** at most **256** forwarded UDP queries and **64** TCP connections are in
progress at once; a UDP query beyond that is dropped unanswered and a TCP connection closed
(logged at most once a minute); names the stub answers itself need no slot
(`client/meshdns/meshdns.go:85-118,300-382`). On each applied map with a non-empty `mesh_domain`
it loads `dns` records (names lowercased; several records per name allowed) and the mesh
domain; **since v0.5.7**, if the lease of the map being applied is over, and **since v0.5.8**
also if the map is quarantined, it loads the mesh domain and **no** records (§14.4).
Behaviour (normative for the split-horizon guarantee):

- Requests must have QR=0 and exactly one question; anything else (or malformed) gets no
  reply. Names are compared lowercased without the trailing dot. Receive buffer 4096 bytes.
- **In the mesh domain** (`qname == mesh_domain` or ends with `.` + mesh_domain): answered
  authoritatively, never forwarded.
  - Exact record match, else (service names) the name with its **first label removed**
    (`grafana.vps.cloud.<mesh>` → `vps.cloud.<mesh>`). Only one label is stripped:
    `a.b.vps.cloud.<mesh>` is NXDOMAIN.
  - Found: RCODE 0 with the A answers (qtype A) or AAAA answers (qtype AAAA) among the
    record's addresses; any other qtype, or no address of that family, gives RCODE 0 with
    no answers (NODATA). Peer records are IPv4 only; operator-defined records (§5.1) may
    carry IPv6 addresses.
  - Not found (including the bare mesh domain and tranche zones): **NXDOMAIN** (RCODE 3).
    No SOA in the authority section.
  - TTL **30 s**. Header flags: QR, AA, RA set; RD copied from the query; ID copied; the
    question is echoed; answer names are written uncompressed.
- **Overridden outside names (new in v0.5.1; `client/meshdns/meshdns.go:448-457`).**
  For a name outside the mesh domain the stub looks for a map record named like the query
  name or, failing that, like the nearest enclosing name (labels are removed from the left
  one at a time, down to the last label); records in the mesh domain are not considered. If
  there is one, the stub answers itself and does not forward, whatever the qtype: RCODE 0
  with the record's A answers (qtype A) or AAAA answers (qtype AAAA); any other qtype (HTTPS,
  MX, …), or no address of that family, gives RCODE 0 with no answers. TTL, header flags and
  the answer name (the query name, uncompressed) are as for mesh names. `0.0.0.0` and `::`
  are returned like any other address. So an override covers its name **and every name
  under it** (`ad.example.com` also answers `x.y.ad.example.com`), and the nearest one wins.
- **Closed short names (new in v0.5.8; `SetClosedNames`, `ShortNames`,
  `client/meshdns/meshdns.go:250-298,458-460`).** While the node has failed closed (§14.4), a
  single-label query name that the last live map made resolvable through a search domain (the
  first label of a record directly under one of the map's `search_domains`) is answered
  NXDOMAIN (TTL 30 s, no answers) instead of being forwarded.
- **Other names** are forwarded byte-for-byte (over UDP when the query came over UDP, over
  TCP when it came over TCP) as described in §14.3; if nothing usable comes back: SERVFAIL
  (RCODE 2, no answers).
- A name not in the map (e.g. a node in a more-trusted tranche) MUST be NXDOMAIN; the stub
  MUST NOT forward mesh-domain queries.
- A client MUST answer a query that an override covers from the map as above and MUST NOT
  forward it (the operator relies on it to block or redirect a name on every node).
  **Interop note:** clients before v0.5.1 load override records but consult the map only
  for mesh-domain names, so they forward such queries like any other name. An override only
  sees the queries that reach the stub: all of them with the all-queries installation of
  §14.2 and with the resolv.conf method; with macOS `/etc/resolver` or systemd-resolved and
  no `dns_upstreams`, only mesh-domain names are sent to the stub and overrides have no
  effect.

The stub loads records even when the OS installation below is refused.

### 14.2 OS installation (`client/oshook/oshook.go:231-402`, `client/oshook/darwin_dns.go`, `client/oshook/linux_dns.go`)

**Domain validation (new in v0.3.0).** Before installing, the client MUST validate
`mesh_domain` and every `search_domains` entry as a domain name (they become a file name
under `/etc/resolver`, `resolvectl` arguments and `/etc/resolv.conf` content): 1–253
characters, at least two dot-separated labels, each label either 1–63 characters of
lowercase `a-z`, `0-9` and inner `-`, or one of the reserved labels `www`, `api`, `relay`,
`_acme-challenge`, `_zp`, `hyperspace`, `subspace`, `zeropoint`, `localhost` (matched
case-insensitively) (`client/oshook/oshook.go:304-336`, `core/validate/validate.go:16-79`).
**New in v0.4.0:** first, `mesh_domain` and every search domain are lowercased and a
trailing dot is removed (DNS names are case-insensitive); a search domain that is still
invalid is **dropped** (logged once per distinct set: `ignoring invalid search domains from the
coordinator`) and duplicates are removed, keeping the order of first occurrence
(`CleanDomains`, `client/oshook/oshook.go:300-318`; `client/daemon/daemon.go:722-734`). The
cleaned values are what the hook installs. If `mesh_domain` is still invalid, **nothing** is
installed for that map (the error is shown in status and retried on the next map).
Coordinator-side name rules (13) only produce valid names, so this matters only against a
misbehaving coordinator. **Interop note:** v0.3.x clients refuse the whole installation if any
search domain is invalid, and refuse an upper-case `mesh_domain`.

Installed after a map is applied, and re-installed only when the cleaned `mesh_domain`,
the `search_domains` list or the usable `dns_upstreams` change (`dnsWant`,
`client/daemon/daemon.go:657-662`; `client/daemon/apply.go:447-460`); a failed installation
is retried with the rest of the map (2 s doubling to 5 min). The closed map keeps all three
(§10.2), so failing closed leaves the installation as it is: the system keeps sending mesh
names (or all names) to the stub. The client checks that the installation is intact and
re-applies it if another program overwrote it: **changed in v0.5.8** (upstream finding W1;
`watchDNS`, `client/daemon/dns.go:53-100`), when the hook reports that a file it depends on
was written, 2, 5, 15 and 45 s after the tunnel came up, and every 5 minutes; up to v0.5.7
every 2 s. During the first minute after the tunnel comes up an overwrite is expected
(systemd-resolved reacting to the new interface) and is not counted in status. The
resolv.conf method detects an overwrite, and since v0.5.8 the macOS method too (the resolver
file, and with all queries taken every enabled service); systemd-resolved always reports
intact. OS tools run by absolute path (`/usr/sbin/networksetup`, `/usr/sbin/scutil`) since
v0.5.8. Removed when the tunnel goes down. Method by host:

| Host | Stub listens on | Installation |
|---|---|---|
| macOS | `127.0.0.1:53530` | write `/etc/resolver/<mesh_domain>` (mode 0644): `# Managed by subspace. Removed when the tunnel goes down.\nnameserver 127.0.0.1\nport 53530\ntimeout 2\n`. Search domains are **not** installed. |
| Linux, lookups go through systemd-resolved: `resolvectl` is in `PATH` **and** either `/etc/resolv.conf` has a `nameserver 127.0.0.53` or `nameserver 127.0.0.54` line, or a `hosts:` line of `/etc/nsswitch.conf` lists `resolve` before `dns` (scanning `hosts:` lines in order, the first of the two tokens found decides) | `127.0.0.1:53530` | `resolvectl dns <if> 127.0.0.1:53530`; `resolvectl domain <if> ~<mesh_domain> <search…>`; `resolvectl default-route <if> false`. Removal: `resolvectl revert <if>`. |
| Linux otherwise | `127.77.0.53:53` | back up `/etc/resolv.conf` to `<state dir>/resolv.conf.orig` and write a managed file in place (through the symlink if it is one): first line `# Managed by subspace (restored on subspace down; original in <backup>)`, then `nameserver 127.77.0.53`, the original's other lines except comments, `nameserver`, `search` and `domain` lines, then `search <map search domains> <original search/domain entries>`. The original nameservers (port 53) become the stub's upstreams. |

**Change from v0.2.1:** a `/etc/resolv.conf` that is merely a symlink into
`/run/systemd/resolve/` no longer selects the resolved method. In systemd-resolved's
"uplink" mode (Amazon Linux 2023's default) that file lists the upstream servers and glibc
queries them directly, bypassing per-link DNS; v0.5.8 uses the resolv.conf method there,
writing through the symlink into resolved's file (which resolved may regenerate; the 2 s
check re-applies it).

**Interop note:** on macOS short names (`ssh vps`) do not resolve because search domains
are not installed; docs/spec.md §0 says the resolver adds every visible tranche as a search
domain.

**All queries (new in v0.5.0).** When the map has `dns_upstreams`, the client routes all of
the system's DNS to the stub (`client/daemon/daemon.go:664-720`, `client/oshook/darwin_dns.go`,
`client/oshook/linux_dns.go`). **Since v0.5.8** it uses only the `dns_upstreams` entries that
can be a resolver (`fallbackResolvers`, `client/daemon/daemon.go:664-684`): valid, port not 0,
no zone, not loopback, unspecified or multicast, and not inside the accepted mesh ranges
(IPv4-mapped entries are unmapped first, duplicates dropped; at most 8 are used); the others
are ignored with a warning. With none left, all queries are not taken:

| Host | Additional listener | Installation for all queries | The system's own resolvers (§14.3) |
|---|---|---|---|
| macOS | `127.0.0.1:53` (UDP and TCP) | for every enabled network service (`networksetup -listallnetworkservices`, skipping `*` disabled ones): save its DNS servers (`networksetup -getdnsservers`) to `<state dir>/macos-dns.json` (0600; services already saved keep their saved values; a saved `127.0.0.1` counts as none), then `networksetup -setdnsservers <svc> 127.0.0.1` for each service not already pointing there. Removal and crash recovery restore service by service (since v0.5.8, finding #110): a service that no longer exists is dropped, one that no longer points at `127.0.0.1` was changed since and is left as it is, the rest get their saved list back (`Empty` for none); services that failed stay in the file for the next attempt, which is deleted when none is left. Intact means every enabled service points at the stub, worked out again only when the system preferences file or the state file changed (every 20 s when that can't be told) (`client/oshook/darwin_dns.go:170-192,343-455`) | the primary service's DHCP servers, `State:/Network/Service/<PrimaryService>/DNS` `ServerAddresses` via `scutil` (port 53, loopback skipped), else the servers saved from manual settings; looked up again when the network or the preferences change (every 10 s for a minute after a change), else at most every 5 minutes (since v0.5.8; every 30 s before) |
| Linux, systemd-resolved | none | as above, plus routing domain `~.` first and `resolvectl default-route <if> true` | nameservers of `/run/systemd/resolve/resolv.conf` (loopback skipped; link-local keep their zone); cached 30 s |
| Linux otherwise | none | unchanged (the managed resolv.conf already sends everything to the stub) | the original nameservers, as before |

If the stub can't bind the additional listener (another program owns `127.0.0.1:53`), the
client logs it once and installs without all queries (system DNS untouched). Without
`dns_upstreams` an earlier takeover is undone (macOS restores the saved settings;
resolved gets `~.` removed and `default-route false`).

**Crash recovery (new in v0.5.0).** Before starting the stub, each new session undoes what
an earlier daemon process left installed (`Recover`, `client/daemon/wiring.go:219`): macOS
restores `macos-dns.json` and, since v0.5.8, removes resolver files of its own left in
`/etc/resolver`; the resolv.conf method restores its backup; resolved needs
nothing (the per-link settings went with the old interface). Since v0.5.8 `subspace
uninstall` does the same (`RestoreDNS`, `client/oshook/oshook.go:259-290`). Without this, a daemon killed
while it held the system's DNS would leave it pointing at a stub that isn't running, and
the next process couldn't resolve the coordinator to get a map.

### 14.3 Where non-mesh names go (new in v0.5.0; `forward`, `race`, `client/meshdns/meshdns.go:464-722`)

For a query outside the mesh domain that no override or closed short name answers (§14.1),
with `F` = the map's usable `dns_upstreams` (only when §14.2's all-queries installation is
active) and `O` = the system's own resolvers:

1. If the name is **local-only**, it goes to `O` only: a single label (no dot), or a name
   in or under `local`, `lan`, `home`, `home.arpa`, `internal`, `localdomain`,
   `localhost`, `corp`, `intranet`, `private`, `10.in-addr.arpa`, `168.192.in-addr.arpa`,
   `254.169.in-addr.arpa`, `d.f.ip6.arpa`, `8.e.f.ip6.arpa`, or `<16–31>.172.in-addr.arpa`
   (`client/meshdns/meshdns.go:509-540`).
2. Otherwise the servers of `F` that are not paused (below) are **raced** (**changed in
   v0.5.8**, upstream finding P9): the first is asked; the next is asked as well when the one
   before has failed or has not answered within **250 ms**; all that were asked stay in the
   race, and the list as a whole has **1.5 s** from the first question. The first reply whose
   RCODE is not SERVFAIL or REFUSED wins. If it is not NXDOMAIN, it is returned.
3. NXDOMAIN from `F` (a LAN or company-internal name the public resolvers don't know): `O`
   is raced the same way with **3 s** for the list; a NOERROR reply from `O` is returned,
   else the NXDOMAIN from `F`.
4. Only SERVFAIL/REFUSED from `F`, or no reply: `O` is raced (3 s for the list); the first
   reply that isn't SERVFAIL/REFUSED is returned, else the last SERVFAIL/REFUSED received
   (from `F` or `O`), else SERVFAIL.
5. **Paused resolvers (changed in v0.5.8).** A resolver that did not answer in the time it
   had, or could not be reached, is paused for **30 s** and at once asked a question of the
   stub's own (`. NS`); a resolver that two queries in a row found slower than 250 ms while a
   later one answered is paused too. A paused resolver is left out of `F` and `O` until a
   probe of the stub's own is answered (a probe goes out when its pause is over); if every
   resolver of `O` is paused, `O` is asked whole. A new `F` clears the pauses. Up to v0.5.7
   `F` was asked in sequence with 1.5 s per server (`O` with 3 s per server), and only when no
   server of `F` replied at all was the whole of `F` skipped for 30 s.

A reply is accepted from a server only if it answers the query: since v0.5.8 a datagram with
another ID or question is ignored and the wait goes on (up to v0.5.7 any reply of at least 4
bytes with the query's ID ended the wait). Without `dns_upstreams` only `O` is used (the
v0.4.x behaviour).

### 14.4 The stub when the lease is over (new in v0.5.7; `client/daemon/apply.go:423-446`)

When a map is applied whose lease is over (§10.2) or, **since v0.5.8**, that is
quarantined, the stub is given the map's `mesh_domain` and an **empty** record set, whatever
`dns` the map carries, and (since v0.5.8) the closed short names of the last live map
(§14.1). This is the case for the closed map (§10.2), which has no records anyway, for a map
from the coordinator that arrives with its lease already over, and for a quarantined map,
whose self record is therefore not loaded either. A map applied with a valid lease and not
quarantined clears the closed names. A map with an empty `mesh_domain` (the closed map of a
node that held no map) does not touch the stub, as before.

With the mesh domain and no records, §14.1 gives:

- every name in the mesh domain, the node's own FQDN included, answers **NXDOMAIN**
  (RCODE 3, AA set), for any qtype, and is never forwarded;
- the short names the last live map made resolvable (`db` for `db.core.<mesh>` with
  `core.<mesh>` a search domain) answer NXDOMAIN too (since v0.5.8): where the OS resolver
  appends search domains (Linux) and the mesh name failed, the bare name would otherwise go to
  the system's resolvers, and whoever answers for the local network could name an address
  of their own for it (upstream finding #111);
- the operator's overrides of outside names (§5.1) are gone with the other records: a
  query for such a name is forwarded like any other name (§14.3), so a name the operator
  blocked or redirected resolves through the resolvers again until the node has a valid
  map;
- names outside the mesh domain are forwarded as in §14.3, with the same `dns_upstreams`
  (the closed map keeps them and the installation is not redone, §14.2).

A client MUST NOT answer a mesh name from the records of a map whose lease is over, and it
MUST NOT forward such a query (§10.2). Records come back with the next map that is applied
with a valid lease.

**Interop note (clients up to v0.5.6):** the map applied at lease expiry and on a 401 had an
empty `mesh_domain`, so the stub was not updated and kept the last map's records, mesh
names and overrides alike, until the next map from the coordinator was applied (§10.2).
A v0.5.7 client empties the records only for a lease that is over, so a quarantined v0.5.7
node keeps resolving its own name, and forwards bare names when failed closed.

---

## 15. Open questions

1. `revoked_serials` is enforced by v0.5.8 clients only against relay certificates
   (§12.3); whether clients should also check it elsewhere (e.g. service certificates of
   peers they connect to) is not specified upstream.
2. Whether the userspace/kernel filter differences in §13.3 are intended; a new client
   SHOULD follow §13.1 and MAY match either column for the listed edge cases.
3. Expected behaviour when two distinct tranches share a level: v0.5.8 closes the
   ceiling both ways (§2.4); docs/spec.md does not address it.
4. Whether coordinators are meant to guarantee monotonic `issued` across clock
   adjustments (§3, §10); v0.5.8 relies on the wall clock.
5. Rule 9 of §13.1 on macOS: v0.5.8 installs no rule there, and whether macOS accepts
   packets for the utun address on another interface was not examined. Upstream's commit
   speaks of "both datapaths on Linux" only.
6. On the kernel datapath a previous mesh address that is still on the interface (05 §5.2)
   is covered neither by the `allow` jump nor by the guard of §13.3; whether the guard was
   meant to cover it is not stated upstream.
7. The coordinator's test on reported addresses (§6.1) does not reach the `public`
   candidate (§6.3 step 3) nor an IPv4-mapped entry of `mapped`. Whether that is intended
   is not stated upstream; its test notes the first (`server/coord/limits_test.go:655`).
   The client's own test (§12.5) covers both.
8. The coordinator accepts a `mesh_cidr` wider than a /8 (`10.0.0.0/7`, `fc00::/7`) that
   its own client then refuses as a mesh range (§3.1). Whether such a deployment is meant
   to work is not stated upstream.
9. With the lease over, operator overrides of outside names stop applying together with
   the mesh records (§14.4). The source's comment speaks only of mesh names ("has no names
   in it: a stale answer would point at an address with no peer"); whether lifting
   overrides is intended is not stated.
10. A bare reply-only entry (§5.2) has no `tranche`, so the client may send to that peer
    through any relay (§12.3), while the coordinator puts the peer into a relay's
    `relay_tickets` bundle only if that relay serves the peer's real tranche (§7.2). A relay
    whose `serves` excludes the peer's tranche can therefore be chosen for it and then lacks
    the peer in its registered bundle; the client skips a relay whose acknowledged
    registration does not name the peer, so this should only cost a choice. Not examined
    further.
11. A v0.5.8 client configures nothing from a map without usable `mesh_ranges` (§11.1), so
    it cannot work with a coordinator up to v0.5.6. Upstream states no minimum coordinator
    version for v0.5.8 clients; the coordinator is meant to be upgraded first (03 §2.1).

## 16. Docs vs code

- docs/spec.md §3c says a zeropoint node "only learns its route targets". v0.5.8 shows a
  gate node every node with a non-empty grant in either direction; with the default policy
  that is only its owner's (service user's) non-gate nodes plus route targets.
- docs/spec.md §4 says both filter implementations enforce identical rules; see §13.3. It
  places nftables on the kernel datapath only ("Linux (kernel WireGuard): nftables rules with
  conntrack on the subspace interface"); since v0.5.6 the userspace datapath on Linux also
  installs a `subspace` table, with the one guard rule (§13.3). Neither the conntrack mark,
  the `output` chain nor the guard is in docs/spec.md; v0.5.8 did not add them.
- docs/spec.md §0 has a paragraph (new in v0.5.7), "Failing closed keeps mesh traffic and
  names inside", which matches §10.2 with these differences. It lists quarantine with
  lease expiry and rejection as a case in which the node "drops its peers, inbound rules
  and names": a quarantined node does not apply the closed map but the coordinator's
  quarantined map (§7.3); since v0.5.8 the client loads no names from it either (§14.4), so
  this part now matches (in v0.5.7 its one DNS record kept the node's own name resolving). It says
  routes to peers are never removed "before `subspace down`": they go whenever the tunnel
  goes down, which also happens on `logout`, when the daemon exits and when it re-executes
  after an update (05 §5.4). And it does not mention the client's tests on `mesh_ranges`
  (§11.1) or on endpoints (§12.5). (docs/spec.md §10, new in v0.5.8, does state that mesh
  ranges must be "private from first address to last" and that addresses outside them are
  ignored.)
- docs/spec.md §3e says of a route's review date "at the date the route stops (fail
  closed)". Since v0.5.6 the coordinator sends new maps at that date (03 §5.5); up to
  v0.5.5 the destination kept the rule until its next map.
- docs/relay.md (sync section, unchanged in v0.5.8) says observations "are merged into that
  peer's candidates" and orders candidates as reported endpoints, peer-observed mappings,
  `Mapped`, public address. Since v0.5.8 observations count only when they confirm an
  address and port the peer reported (§6.2) and come **last**, after the public address
  (§6.3). docs/spec.md §10 states the v0.5.8 order ("the node's own endpoints; its
  relay-seen mappings …; that address with the WireGuard port; addresses peers confirm") and
  that "an observation never adds an address the node did not report"; that matches the code.
- docs/spec.md §10 says reply-only peers "carry only node id, WireGuard key, ML-KEM key or
  its hash, and mesh addresses: no name, FQDN, tranche, endpoints, PQ port, SSH port or
  client version". In the JSON a bare entry still has the keys `name`, `fqdn`, `tranche`
  (as `""`) and `pq_port` (as `0`), since those fields have no `omitempty`
  (`core/api/api.go:470-504`), and `may_open: false`; the values are withheld, not the keys
  (§5.2). It also describes the bare entry as the rule; in code it applies only when both
  nodes send a token or `-withhold-from-old-clients` is set, as the same section then says.
- docs/spec.md §10 says the larger PQ fragment form and the client's choice of it are made
  "to a peer on v0.5.8 or later"; the client goes by the map's `client_version`, which a bare
  entry does not carry, so toward a reply-only peer in a bare entry the old forms are always
  used (§12.2).
- `api.Peer`'s comment says nodes "use the v1 PQ exchange only with peers on a release older
  than v0.2.0"; there is no v1 exchange since v0.5.5 (§12.2).
- Neither docs/spec.md nor the package comment of `client/filter` (`client/filter/filter.go:3-20`,
  which still reads "ICMP echo requests pass from sources that have any inbound rule;
  everything else is dropped") describes what v0.5.7 does with echo replies and ICMP
  errors (§13.2) or the flow table saved across a restart (§13.4); both exist only in code.
  docs/spec.md §10 states the v0.5.8 TCP lifetimes (24 h once packets went both ways,
  15 min unanswered, 30 s after each packet this node sends once a FIN was seen), which
  match §13.2.
- docs/spec.md §0 promises search domains everywhere; macOS does not install them (§14.2).
- docs/spec.md §0 (the v0.5.1 paragraph on overrides) says clients answer overrides "on
  desktop … while `dns upstream` is on". With the resolv.conf method every query reaches the
  stub in any case, so overrides also apply there with `dns upstream off` (§14.1). The same
  paragraph describes Android; the v0.5.8 source tree contains no Android client.
- Resolved in v0.4.0's docs/relay.md: clients report `mapped`/`nat` only on the userspace
  datapath (§6.3). On the kernel datapath the relay echoes leave from the PQ socket, whose NAT
  mapping is not WireGuard's, so offering it as a WireGuard candidate would be wrong; kernel nodes
  therefore never get relay-observed mapping candidates (Linux nodes behind NAT default to the
  userspace datapath, 05 §8). Earlier docs/relay.md said kernel nodes report it.
- `tranche.routable` does not enter map computation; it is enforced only when a route is
  created (`server/db/db.go:968`).
