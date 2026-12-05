<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 04 — Network maps, policy and enforcement

Release: **v0.5.12** (snapshot commit c0f35a3). Copyright (c) 2026, Mirae Research.

This document specifies:

- **Part A (coordinator):** the policy model and the exact algorithm by which the
  coordinator builds each node's `NetMap` — peer visibility, the downhill flow rule,
  pinholes and routes, owner scope, node restriction, `may_open`, `ports`, inbound rules
  (including the SSH port mapping), DNS records and search domains, endpoint candidates
  (including relay-observed mappings), revoked serials, quarantine, relays and tickets,
  what a reply-only peer's entry carries, and when the clock alone makes new maps.
- **Part B (wire):** the `NetMap` JSON schema.
- **Part C (client):** exactly how a client applies a map — which maps it accepts, which
  addresses in a map it refuses, which WireGuard peers it configures, endpoint choice, the
  inbound packet filter (stateful semantics on both datapaths, destination check, revocation
  of established flows), failing closed, the mesh DNS stub and OS DNS installation.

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
state of every node. Since v0.5.8 that read is decoded once per (store sequence, live-state
generation) and shared by every map built while both stand (`meshView`,
`server/coord/mesh.go:17-123`; inputs at `server/coord/coord.go:126-144,448-471,643-652`):

| Input | Content (store tables; see 13 for full schemas) |
|---|---|
| Tranches | `id, name, level (0–1000, 0 = most trusted), exposed, routable, gate, relay, subnet4, subnet6, last_ip4` |
| Users | `id, username, status (active \| suspended)` |
| Nodes | `id, owner_user_id, tranche_id, name, mesh_ip4, mesh_ip6, wg_pubkey, mlkem_static_pubkey, node_cert_serial, node_cert_not_after, prev_cert_serial, prev_cert_not_after, node_certs[], service_certs[], revoked_certs[], restrict_scope, key_expires_at, status (active \| disabled \| quarantined)` |
| Groups | `id, name, members[] (user ids)` |
| Policy | one row: `rules[]` (§2) |
| Pinholes | `from_node_id \| from_tranche_id, to_node_id, ports[], expires_at` |
| Routes | `gate_node_id \| gate_tranche_id, target_node_id, target_port, status (active \| disabled), review_at` |
| Relays | `node_id, priority, endpoints[], serves[], status` |
| Retired certificates | `serial, not_after` of certificates of deleted nodes (§4) |
| DNS records, DNS settings | operator-defined records (§5.1) and the fallback resolvers (`dns_upstreams`) |
| Deployment | `mesh_domain`, `mesh_cidr` (sent as `mesh_ranges`, §3) |
| Live state | per node, from its last sync (03 §5.3): `endpoints, public, wg_port, pq_port, ssh_port, observed, mapped, nat, client_version, instance` |
| Now | coordinator clock, UTC |

`node_certs[]`, `service_certs[]` and `revoked_certs[]` are lists of `{serial (hex), not_after}`
(`core/model/model.go:336-397`); they feed `revoked_serials` only (§4).

`mesh_ip6` and `subnet6` are still never assigned by v0.5.12 (no code path sets them except
clearing `mesh_ip6` on tranche moves, `server/hostctl/commands.go:378`); every IPv6 field
below is therefore absent in practice but MUST be handled as specified if present.

*(Informative.)* Since v0.3.0 the coordinator hands out a tranche's IPv4 addresses round
robin from the last one handed out (`last_ip4`; on older tranches from the highest address
in use), so a deleted node's address — for which peers may still hold flows or rules — is not
reused until the subnet wraps (`server/coord/coord.go:473-516`). v0.2.1 reused the lowest
free address.

## 2. Policy model

### 2.1 Definitions (`core/policy/policy.go:144-190`)

- **Active(n)** ⇔ `n.status == "active"` ∧ `now < n.key_expires_at` ∧ the owner user exists
  ∧ `owner.status == "active"`. (Quarantined, disabled, owner-suspended, owner-missing and
  key-expired nodes are all *not active*.)
- **IsRelay(n)** ⇔ n's tranche exists and has `relay = true`. Relays are never mesh peers:
  no flow, pinhole or route involves them.

### 2.2 Rules (`core/policy/policy.go:31-114`)

Stored form (JSON, field names exact):

| JSON | Type | Meaning |
|---|---|---|
| `from` | string | subject: `"*"`, `"user:<user id>"`, `"group:<group id>"` |
| `to` | string | target: `"*"`, `"self"`, `"user:<id>"`, `"group:<id>"`, `"node:<id>"`, `"tranche:<id>"` |
| `ports` | []PortRange | non-empty; each `{proto: "tcp"\|"udp", from ≥ 1, to ≥ from}` |
| `ssh_as` | []string, omitempty | SSH principals (09). **Since v0.5.8** each must be a POSIX login name: 1–32 characters of `A-Z a-z 0-9 . _ -`, not starting with `-`; a policy with any other value is refused (`core/policy/policy.go:77-81`, `core/validate/validate.go:65-82`) |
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

### 2.4 Tranche ceiling (`core/policy/policy.go:232-283`)

`ceilingOpen(src, dst)`, with `S` = src's tranche, `D` = dst's tranche:

1. S or D missing → closed.
2. `S == D` and `S.gate` → closed (gate nodes never talk to each other).
3. `S.gate` → closed, **whatever the levels (new in v0.5.8)**: a second gate tranche, or any
   tranche with a higher level number than the gate tranche, is not downhill from a
   zeropoint host. Until v0.5.7 a gate tranche opened to every tranche with a higher level
   number, like any other tranche.
4. `S == D` → open.
5. `S.level < D.level` → open (more trusted may open to less trusted).
6. otherwise → closed. This includes **two different tranches with equal level**, in both
   directions.

### 2.5 Exceptions (`core/policy/policy.go:285-311`)

For a pair (src, dst):

- **pinhole ports** = ∪ `p.ports` over pinholes with `p.to_node_id == dst.id` ∧
  `now < p.expires_at` ∧ (`p.from_node_id == src.id` ∨
  (`p.from_tranche_id ≠ ""` ∧ `p.from_tranche_id == src.tranche_id`)). **Since v0.5.8**
  the set is empty when src's tranche is a gate tranche: the store refuses a pinhole that
  starts there (`server/db/db.go:959`), and one that exists anyway MUST NOT count.
- **route ports** = ∪ `{tcp r.target_port}` over routes with `r.target_node_id == dst.id` ∧
  `r.status == "active"` ∧ `now < r.review_at` ∧ (`r.gate_node_id == src.id` ∨
  (`r.gate_tranche_id ≠ ""` ∧ `r.gate_tranche_id == src.tranche_id`)). Routes are always
  TCP. **Since v0.5.8** the set is empty unless src's tranche is a gate tranche: a route is
  a grant to a zeropoint host and counts only while its gate node is in a gate tranche.

Together with §2.4 step 3: nothing but an active route opens a connection out of a gate
tranche (finding #55).

### 2.6 Owner scope and restriction

- **ownerScope(src, dst)** = ∪ `rule.ports` over rules with
  `subjectMatches(rule.from, src.owner)` ∧ `targetMatches(rule.to, src, dst)`
  (`core/policy/policy.go:313-322`).
- **restricted(src, dst)** ⇔ `src.restrict_scope ≠ ""` ∧ no comma-separated, whitespace-trimmed
  element `t` of it, other than `"*"`, satisfies `targetMatches(t, src, dst)`
  (`core/policy/policy.go:324-337`, `core/model/model.go:509-522`). It can only narrow.
  Only the empty string is "no restriction": a scope of blanks or commas is a list of
  targets that match nothing (the node may open nothing). **Since v0.5.8** `*` is not a target
  (the store accepts only `self`, `user:<id>`, `group:<id>`, `node:<id>`, `tranche:<id>`,
  `core/model/model.go:500-505`). Until v0.5.7 `*` as an element lifted the restriction.

### 2.7 Grants — the single source of truth

`Grants(src, dst)` = the set of ports src may **open new connections** to on dst
(`core/policy/policy.go:339-358`):

```
if src.id == dst.id or !Active(src) or !Active(dst) or IsRelay(src) or IsRelay(dst)
   or restricted(src, dst):
    return ∅
pin, route := exceptions(src, dst)
owner := ownerScope(src, dst) ∪ route          # a route is its own owner grant
if ceilingOpen(src, dst): return owner
return owner ∩ (pin ∪ route)                    # exceptions lift the ceiling only for their ports
```

(v0.5.8 returns ∅ early when the ceiling is closed and there is no exception; the result is
the same.)

A coordinator MUST compute exactly this set. Consequences: a pinhole never grants
anything by itself (owner scope must also cover the port); a route grants its TCP port
even when no rule covers it; nothing lifts restriction or inactivity; out of a gate
tranche only a route grants anything (§2.4, §2.5).

`Check(src, dst, proto, port)` (`core/policy/policy.go:360-394`) is the explanatory
single-port form used by `hyperspace policy test` (informative): it returns the first
failing step of `inactive → relay → ceiling → owner-scope → restriction`, else
`allowed`. Its allow/deny result equals `Grants(src,dst).Contains(proto, port)`.

### 2.8 SSH port mapping (`server/coord/netmap.go:478-487`)

SSH is authorized as `tcp/22` wherever the target's managed sshd actually listens. With
`port` = the target node's live `ssh_port`:

```
withSSHPort(g, port) = g                       if port == 0 or port == 22 or !g.Contains(tcp, 22)
                     = g ∪ {tcp port..port}     otherwise
```

It is applied after `Grants`, to both directions of every pair (§5 step 2). If the target
has not synced since the coordinator started, its `ssh_port` is unknown (0) and no
mapping happens. **From v0.5.12** a target whose managed sshd fell back to port 822 (09 §5.2)
reports `ssh_port` 822, which the coordinator now keeps (03 §5.3), so a `tcp/22` grant also
opens `tcp/822` toward it; a v0.5.11 coordinator stored 0 for it and opened nothing.

## 3. Map header and `self` (`server/coord/netmap.go:121-164`)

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
5. **New in v0.5.7:** `mesh_ranges` = the deployment's `mesh_cidr`, unchanged and in its
   order (`server/coord/netmap.go:146`). It is in every map, quarantined ones included.
   `dns_upstreams` = the configured fallback resolvers (§8.1), likewise in every map.

**`mesh_ranges` is required by clients from v0.5.8 on.** Such a client assigns its address and
configures a peer only if the address lies in one of the map's `mesh_ranges`, and uses a
range only if it is canonical, no wider than /8 and wholly inside `10.0.0.0/8`,
`172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7` (§11). A coordinator MUST therefore send
`mesh_ranges` covering every mesh address it hands out, and each range MUST satisfy those
conditions; at most the first 8 acceptable ranges are used.
**Interop note:** upstream's own deployment check is weaker than its client: it requires
only that each `mesh_cidr` prefix's first address is private (`core/validate/validate.go:199-229`),
so a `mesh_cidr` such as `10.0.0.0/7` passes `hyperspace init` and is then ignored by every
v0.5.8+ client, which leaves those clients without an address or peers. A coordinator
before v0.5.7 sends no `mesh_ranges` at all, with the same result for v0.5.8+ clients
(§11): upgrade the coordinator first.

**`issued` monotonicity.** v0.5.12 clients ignore a map whose `issued` is earlier than the
map they currently hold (§10). A coordinator MUST therefore never issue a node a map with an
`issued` earlier than one it issued that node before; v0.5.12 uses the wall clock (`now`), so
the coordinator's clock MUST NOT step backwards (see the interop note in §10).

## 4. Revoked serials and quarantine (`server/coord/netmap.go:158-164,489-526`)

1. `revoked_serials` = the sorted (ascending, as strings), de-duplicated union of:
   - for **every node in the store that is not Active** (including relays, and including
     `self` if self is not active), every certificate on record for it that has not expired
     (`Node.LiveCerts`, `core/model/model.go:425-449`): its current node certificate
     `node_cert_serial` (with `node_cert_not_after`; on rows from before that was recorded,
     taken as unexpired), **since v0.5.8** also the previous one (`prev_cert_serial`) and
     every entry of `node_certs` (all unexpired node certificates issued to the node, so
     superseded ones are revoked with it and not only the newest; finding #49), and each
     entry of its `service_certs`;
   - for **every node** (active or not): the serial of each entry of its `revoked_certs`
     with `now < not_after`. These are certificates retired before expiry because the node's
     owner, tranche or name changed (`node transfer`, `node demote`, a rename, or a renewal
     into a new identity; `core/model/model.go:451-468`);
   - the unexpired certificates of **deleted nodes** (the `retiredcerts` table, filled when
     a node is deleted: its live and already-revoked certificates; since v0.4.0,
     `server/coord/netmap.go:556-582`).

   Only entries with `now < not_after` are listed (v0.5.0 listed an inactive node's current
   certificate whatever its recorded expiry).

   Omitted when empty. Serials are lowercase hex without leading zeros (Go
   `big.Int.Text(16)` of the certificate serial). The same list is sent to relays
   (`RelaySyncResponse.revoked_serials`, 08) and zeropoint (`GateConfig.revoked_serials`, 11)
   (`server/coord/gate.go:148`, `server/coord/relay.go:259`).
2. If **self is not Active** (quarantined, disabled, owner suspended, keys expired):
   set `quarantined = true` and return the map now: no peers, no inbound rules, DNS with
   only the self record, empty search domains, no relays, no tickets (`mesh_ranges` and
   `dns_upstreams` are present as in any map).

v0.2.1 listed only the `node_cert_serial` of inactive nodes. Service certificates were not
recorded by the coordinator before v0.3.0, so certificates issued by a v0.2.x coordinator
are never listed.

## 5. Peers, inbound rules and DNS (`server/coord/netmap.go:165-238`)

Iterate over all nodes **sorted by node id** (byte-wise string order), skipping self and
relay-tranche nodes. For each `other`:

1. `out = Grants(self, other)`, `in = Grants(other, self)`.
2. `out = withSSHPort(out, other.ssh_port)`, `in = withSSHPort(in, self.ssh_port)`
   (live ssh ports; 0 if unknown).
3. If `out` and `in` are both empty: **skip** — the node is invisible (no key, address,
   name or endpoint is disclosed).
4. Append a peer. `may_open = !out.Empty()`. The entry is **full** if `may_open`, or if it
   is not *bare* (§5.2); otherwise it is **bare** and carries only the first four rows:

   | Field | Value | In a bare entry |
   |---|---|---|
   | `node_id` | other's | yes |
   | `wg_pubkey` | other's WireGuard key (32 bytes) | yes |
   | `mlkem_static_pubkey` or `mlkem_static_sha256` | other's ML-KEM-768 encapsulation key (1184 bytes), or its SHA-256 in place of the key (§5.3) | yes |
   | `mesh_ip4`, `mesh_ip6` | other's addresses | yes |
   | `may_open` | `!out.Empty()` | yes (`false`) |
   | `name` | other's | `""` |
   | `fqdn` | `<other name>.<other tranche name>.<mesh_domain>` | `""` |
   | `tranche` | other's tranche name | `""` |
   | `ports` | `out.Ranges()` (absent when `may_open` is false) | absent |
   | `endpoints` | `candidates(other)` (§6), only if other has live state | absent |
   | `pq_port`, `ssh_port`, `client_version` | other's live values, only if it has live state (else 0 / absent / absent) | 0 / absent / absent |
   | `instance` | **new in v0.5.8:** other's live session token (§5.4), only if `may_open` and other has live state | absent |
   | `caps` | **new in v0.5.11:** the wire forms self may use with other (§5.5) | `["punch2","pq-large-fragments"]` |

   `client_version` is what the peer reported on its last sync after sanitizing: since
   v0.3.0 a value that is not 1–64 characters of (case-insensitively) `a-z 0-9 . - + _` is
   stored as empty and therefore omitted (`server/coord/enroll.go:151-158`,
   `server/coord/nodeapi.go:381`).

   A peer with `may_open = false` is a **reply-only** peer: it is configured so that
   replies to connections *it* opens can flow, but self may not open anything to it.
   (`out` here is the grant after step 2, so `ports` includes a mapped SSH port.)
5. If `in` is non-empty, append an inbound rule
   `{peer: other.id, sources: [other.mesh_ip4/32] (+ [other.mesh_ip6/128] if valid), ports: in.Ranges()}`.
6. If `may_open`: append the DNS record `{name: peer.fqdn, addr: other.mesh_ip4}` and add
   `<other tranche>.<mesh_domain>` to `Z`. Reply-only peers get **no** DNS record (a node
   cannot resolve names it may not reach). Peer records are IPv4 only.

Then the operator-defined records (§5.1) are appended, and `search_domains` = `Z` in the
order a resolver should try them (**changed in v0.5.11**; until v0.5.10 sorted ascending)
(`orderSearchDomains`, `server/coord/netmap.go:293-327`):

1. self's own tranche zone `<self tranche>.<mesh_domain>`;
2. the other tranche zones, by tranche **level** ascending (0, the most trusted, first), then
   by name;
3. `mesh_domain` itself (§5.1), and anything that is not a tranche zone, last.

Tried in name order, a short name could resolve in a less trusted tranche that sorts first
before the node's own. A coordinator SHOULD produce this order; clients put their own
tranche first themselves (§14.2), so the first entry is right even from an older coordinator.

### 5.1 Operator-defined records (new in v0.5.0; `server/coord/netmap.go:232-234,584-656`)

The coordinator's `dnsrecord` table (13 §13.2.16) holds extra names, each with node targets
and/or literal addresses and an optional tranche list. For each record in name order, a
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
AAAA answers). A record with no answers left is omitted. If any record that `self`
receives lies under the mesh domain but outside every tranche zone, `mesh_domain`
itself is added to `Z`, so short names work.

**Overrides of outside names (new in v0.5.1).** A record's name may be any valid domain
name, not only one under the mesh domain (`core/model/model.go:845-915`; the admin command
is in 13 §13.6.11). Such a record sits under no tranche zone and no node, so of rules 1–3
only the tranche list limits who receives it, and it never adds a search domain. Its
literal addresses may be `0.0.0.0` or `::`, which clients answer as given and which thereby
block the name. On the wire it is an ordinary `DNSRecord` whose `name` is not under
`mesh_domain`; what a client does with it is in §14.1. **Interop note:** clients before
v0.5.1 load the record but never consult it (their stub forwards every name outside the
mesh domain), so an override is silently without effect on them.

A coordinator MUST NOT send a node a record, or a node-target answer, that rules 1–3 and
the reachability check exclude: the record name or address would reveal a node the
receiver may not reach.

Ordering guarantees: `peers` and `inbound` follow node-id order; `dns` is the self record
followed by may-open peers in node-id order, then operator-defined records in name order;
`search_domains` as above (v0.5.11); `revoked_serials` sorted.
A coordinator SHOULD produce the same orders (clients do not depend on them, but they make
maps reproducible).

### 5.2 Bare entries for reply-only peers (new in v0.5.8; `server/coord/netmap.go:180-213`)

A reply-only peer's name, tranche, addresses, ports and client version tell an edge or gate
host where the more trusted machines of its users are, what they are called and what they
run (finding #37). Since v0.5.8 a reply-only peer's entry is therefore **bare** (keys and
mesh addresses only, §5 step 4) when

```
bare = WithholdFromOldClients
       or (self has live state with a non-empty instance
           and other has live state with a non-empty instance)
```

`instance` is the session token of §5.4, which clients send from v0.5.8 on;
`WithholdFromOldClients` is the coordinator option `hyperspace serve
-withhold-from-old-clients` (off by default; `server/cmd/hyperspace/main.go:263,280-286`).
The reason for the condition: a node without the peer's address can't start the PQ
exchange after its daemon starts over; the token is what has the *other* side start it
(§12.2, 06). A client before v0.5.8 neither sends a token nor acts on one, so a pair with
such a client in it keeps the full entry until the operator sets the option.

Requirements:

- A coordinator MUST NOT put a name, FQDN, tranche, endpoint, port or client version into
  a bare entry, and MUST NOT send `instance` for a peer the receiver may not open.
- A client MUST accept a peer whose `name`, `fqdn` and `tranche` are empty, with no
  `endpoints`, `pq_port: 0` and no `client_version`, and configure it as a WireGuard and PQ
  peer all the same (§12): its endpoint is learned from the peer's own handshake, or is the
  relay path. Clients before v0.5.8 already tolerate such an entry (every field was
  optional in practice) but can be without a tunnel to that peer for minutes after a
  restart, which is why they are not sent one by default.

**Interop note (transition).** Until the option is set, the trimming protects nothing from
a node that leaves its token out (it is told what an old client is told). No DNS record
exists for a reply-only peer in either form (§5 step 6).

### 5.3 ML-KEM keys by hash (new in v0.5.8)

An ML-KEM-768 key is 1184 bytes, about two thirds of a map, and never changes for a node
id. A coordinator MAY replace `mlkem_static_pubkey` of a peer by `mlkem_static_sha256` =
SHA-256 of the key (32 bytes, `api.KEMHash`, `core/api/api.go:213-218`), under all of these
conditions (`server/coord/netmap.go:55-71`, `server/coord/nodeapi.go:268-280,333-340`):

1. the request's `caps` lists `kem-hash` (03 §5.3);
2. the request did not set `need_kem`;
3. the node holds the map this coordinator last sent it (the request's `known_version` is
   that map's version), and that map listed the peer (so the key was sent, in full or by a
   hash the node resolved).

Otherwise the key MUST be sent in full. Exactly one of the two fields is present for each
peer. The coordinator also sends the keys in full when the node's last map named some by
hash and this request doesn't list `kem-hash` (a daemon rolled back to an older build).
A map built outside the node API (`BuildNetMap`) always carries the keys.

Client side: §10.1. The request fields and the `Subspace-Sync-Caps` header are in
03 §5.1.1–§5.1.3.

### 5.4 Session token (`instance`, new in v0.5.8)

Each sync reports `instance`, a token the client makes anew every time its daemon brings
the tunnel up (upstream: 8 random bytes as 16 lowercase hex characters,
`client/daemon/daemon.go:533-539`). The coordinator keeps it only if it is 1–32 characters
of `a-z 0-9`, else as empty (`server/coord/enroll.go:160-167`), and passes it, as
`Peer.instance`, to the nodes that may open connections to the reporting node
(`server/coord/netmap.go:209-212`). A change of a node's token is a live-state change and
makes new maps (§6.1). What the receiving client does with it is in §12.5.

**Since v0.5.11** a new token or a new `client_version` reaches maps at most 5 times per node,
then once per 5 minutes (`limitSyncIdentity`, 03 §3.1, §5.3 step 5): past that, maps keep the
old token and version while the rest of the report goes through. Every new token has each
peer that may open connections to the node start a new key exchange with it, so a node that
restarts its daemon in a loop could otherwise keep all those peers re-keying. A node that
restarts more often than that is, for its peers, not restarted until the next token is
free: they re-key at their next rotation (about 2 minutes) instead of at once (06 §7.9).

### 5.5 Peer capabilities (`caps`, new in v0.5.11)

`Peer.caps` lists the v0.5.8 wire forms self may use with the peer
(`core/api/api.go:520-537`, `server/coord/netmap.go:329-351`):

| Name | Form |
|---|---|
| `punch2` | Punch2 (07 §10.1): send it, and neither send nor answer the old Punch, toward this peer |
| `pq-large-fragments` | the two-fragment PQ message form (06 §6.1) toward this peer |

The coordinator gives a peer **both** when any of these holds, and **none** otherwise:

```
caps = both  if  WithholdFromOldClients                   (no pre-v0.5.8 client is left)
             or  the entry is bare (§5.2)                  (both nodes send a session token)
             or  (other has live state with a non-empty instance
                  and other's client_version is a release vX.Y.Z ≥ v0.5.8)
```

(With `WithholdFromOldClients` every reply-only entry is bare, so the first condition covers
only may-open peers.) What the peer reports changes only the forms of its own pairs. A client
reads `caps` as in §12.2 and §12.4: when **any** peer of the map carries `caps`, the map's
coordinator states them and a peer without them gets the old forms; when none does, the
client falls back to `client_version` (v0.5.8 or later). Unknown names MUST be ignored. This
replaces the version test for two reasons: a bare entry has no `client_version`, so before
v0.5.11 the forms toward a reply-only peer were always the old ones; and a build that is not
an exact `vX.Y.Z` (`dev`, `vX.Y.Z-N-g…`) got the old forms (README hazard 20).

**Interop note:** a coordinator before v0.5.11 sends no `caps`; v0.5.12 clients then decide by
`client_version` as v0.5.8 – v0.5.10 do. Clients before v0.5.11 ignore `caps`. A
third-party client that reports `vX.Y.Z` ≥ v0.5.8 and a session token MUST therefore speak
both forms, as before; one that does not MUST NOT report such a version.

## 6. Endpoint candidates

Limits (`server/coord/netmap.go:24-31`): reported endpoints per node **16**; observed
addresses per peer **8**, of which at most **2** from any one observer; candidates per peer
**24**; observations accepted per sync **64**; relay-observed mappings per node **8**
(`server/coord/nodeapi.go:405-410`).

### 6.1 Live-state inputs (`server/coord/nodeapi.go:376-466`)

From the peer's own sync (03 §5.3), each list deduplicated:

- `endpoints`: IPv4-mapped addresses unmapped, then kept only if *usable*, in the node's
  order, at most 16. *Usable* (`usableAddr`, `server/coord/nodeapi.go:414-444`): valid, port
  ≠ 0, not unspecified, multicast, loopback or link-local, and **since v0.5.7** without an
  IPv6 zone and not inside the deployment's `mesh_cidr` (a zoned endpoint made kernel-datapath
  nodes refuse their whole peer update, finding #30; a mesh address is no underlay).
  **Since v0.5.11** also not in `0.0.0.0/8`, `100.64.0.0/10`, `192.0.0.0/24`,
  `198.18.0.0/15`, `240.0.0.0/4` (which holds `255.255.255.255`), `100::/64`, `2001:2::/48`,
  the relay path prefix `fd73:7562:7370::/48`, or link-local / interface-local multicast
  (03 §5.3 has the table). Private addresses stay.
- `observed`: `{peer, addr}` pairs with `addr` unmapped and usable, `peer` non-empty and not
  the reporting node; at most 64 (the first 64 as reported). **Since v0.5.2–v0.5.5** the kept
  list is then sorted by `peer`, then `addr`: clients up to v0.5.1 list observations in map
  order, which differs from one sync to the next, and unsorted every such sync counted as a
  change of live state.
- `mapped`: usable addresses (unmapped since v0.5.11), in the node's order; at most 8. `nat` ∈ {`""`,
  `"none"`, `"endpoint-independent"`, `"symmetric"`, `"unknown"`}, anything else stored as
  `""`.
- `public`: the source address of the sync request (unmapped), and `wg_port`.
- `pq_port`, `ssh_port` (**v0.5.11**): kept only if `pq_port` is `wg_port + 1`, or ≥ 1024
  and ≠ `wg_port`, and `ssh_port` is 22, 822 (**v0.5.12**; the managed sshd's fallback) or
  ≥ 1024; otherwise 0 (03 §5.3).
- `instance` (§5.4), `client_version` (§5 step 4).

**What counts as a change** (`sameForMaps`, `server/coord/coord.go:520-597`): a difference in
`client_version`, `instance`, `endpoints`, `public`, `wg_port`, `pq_port`, `ssh_port`,
`observed`, `mapped` or the effective mapped candidates (§6.3 step 2) bumps the map version
(03 §5.5). The time of the sync, `nat` by itself, and the diagnostic fields do not.
**Since v0.5.6** a node gets a budget of such changes (burst 20, one more every 30 s,
`server/coord/limits.go:52-56`); past it the coordinator keeps the node's previous state
until a later sync, without refusing the request. **Since v0.5.11** all nodes of one owner
share a second budget (burst 100, one more every 2 s, `server/coord/limits.go:63-64`), and a
new `instance` or `client_version` takes a token from a third (burst 5, one per 5 min; past it
those two fields keep their old values, §5.4) (`server/coord/coord.go:529-570`). The first
report of a node, and reports of a node that is not Active (it is in nobody's map), don't use
the budgets; the latter don't bump the version.

### 6.2 Observed index (`server/coord/netmap.go:353-429`)

Built once per view from all nodes' live state. Each observer contributes at most 2
addresses per peer and the 8 slots are filled **round robin across observers** (since
v0.3.0). **Since v0.5.8 an observation confirms an address the observed node reported
itself; it never adds one** (finding #36):

```
confirms(p, a) :=                           # p: the observed node's live state; a unmapped
       a ∈ p.endpoints
    or (p.public valid and p.wg_port != 0 and a == p.public:p.wg_port)
    or (p.public valid and a.ip == p.public and a ∈ p.mapped (each unmapped))

per := {}                                  # peer id -> one address list per observer, in observer order
for observer o in live-state node ids, sorted ascending:
    skip unless o exists in the store, Active(o), !IsRelay(o)
    mine := {}                             # peer id -> []AddrPort (≤ 2)
    for ob in o.observed (in stored order, §6.1):
        p := node ob.peer; skip if p doesn't exist or p == o
        skip if ob.addr already in mine[p] or len(mine[p]) >= 2
        skip if p has no live state or !confirms(p, ob.addr)                 # new in v0.5.8
        skip if Grants(o, p) and Grants(p, o) are both empty   # can't plant candidates for strangers
        append ob.addr to mine[p]
    for each p with a non-empty mine[p], in order of first appearance: append mine[p] to per[p]
idx := {}                                  # node id -> []AddrPort
for each peer p in per:
    for round in 0, 1:
        for l in per[p] (observer order):
            if round < len(l) and l[round] not in idx[p] and len(idx[p]) < 8:
                append l[round] to idx[p]
```

The only address an observation can still bring into a candidate list is a mapping the
node reported itself, on the address its syncs come from, that §6.3 step 2 does not take on
the node's word because its NAT is not known to keep mappings. History: v0.2.1 took
observations first come, first served, up to 8 per peer; v0.3.0–v0.5.5 took any address a
permitted peer reported; v0.5.6–v0.5.7 took one only if its **host** was one the node
reported or synced from (it could add a port, and observations came before the node's own
mapping in the list).

### 6.3 Candidate list (`server/coord/netmap.go:431-457`, `server/coord/coord.go:146-182`)

```
candidates(other) = dedupe, skip invalid, cap 24, in this order:
    1. other's reported endpoints, in its order
    2. other.mapped, in its order — only if other.nat == "endpoint-independent", and an IPv4
       mapping only if its address equals other.public (the address other's syncs come from),
       an IPv6 mapping only if it lies in the /64 of other.public or of one of other's
       reported endpoints (v0.5.11)
    3. other.public : other.wg_port      (only if public is valid and wg_port != 0)
    4. idx[other] (what permitted peers confirm, §6.2)
```

**The order changed in v0.5.8** (v0.5.0: endpoints, observed, mapped, public). The
restriction of step 2 to the sync address is also **new in v0.5.8**: a relay's echo is not
authenticated, so a relay, or whoever answers in its place, could otherwise name any host as
the node's mapping and have its peers send their handshakes there. **Since v0.5.11** the
same holds for IPv6 within a /64: until v0.5.10 an IPv6 mapping was taken as reported, so a
node (or a relay answering it) could name any IPv6 host and port.

Entries are not sorted and not filtered further than §6.1 (a reported endpoint may be private
or IPv6). The coordinator MUST NOT reorder: the order is the peer's preference. Step 2 is the
address relays observed for the node's own UDP socket (07): behind an endpoint-independent
NAT that mapping is the same for every destination but need not keep the WireGuard port, so
step 3's guess can miss it; behind a symmetric NAT mappings are per destination and are not
offered. The public address in step 3 is correct behind 1:1 NAT (e.g. cloud elastic IPs) and
lets peers detect "same NAT" (§12.4).

**Interop note:** v0.5.12 clients report `mapped`/`nat` only when they run the userspace
datapath (they discover the mapping from their WireGuard socket; `client/daemon/sync.go:168-171`).
Kernel-datapath nodes never get step-2 candidates. A v0.2.x coordinator ignores `mapped`
entirely and uses the v0.2.1 first-come observed index.

## 7. Relays and tickets

### 7.1 Relays (`server/coord/netmap.go:254-289`)

`relays` = every relay record with `status == "active"` whose node exists and is Active,
and whose `serves` is empty or contains self's tranche id, as
`{name: relay node name, node_id, identity: <name>.relay.<mesh_domain>, priority, endpoints: [{transport, host, port}], serves}`,
sorted by `priority` ascending, then `name`. Omitted when empty.
**New in v0.5.8:** `serves` = the **names** of the tranches the relay record serves, sorted;
omitted when the relay serves all. A client sends to a peer through a relay only if the
relay serves the peer's tranche (§12.3). **Changed in v0.5.11:** `serves` lists only the
served tranches that self sees: its own and those its peers' entries name (`tranche` of
full entries); the others are no business of the node
(`server/coord/netmap.go:246-272`).
**Interop note (v0.5.11 `serves`):** the relay itself is listed only when it serves self's
tranche (above), and self's tranche is always visible, so a listed relay's `serves` is
never empty unless the relay serves all; the filter only drops names. Reply-only peers in a
bare entry carry no `tranche` (§5.2), so their tranches are not added to the visible set; a
client has no tranche for such a peer to test against `serves` anyway (§12.3).

**Interop note:** a relay with no endpoints would be emitted with `"endpoints": null`; this is
unreachable in v0.5.12 because the store refuses an `active` relay without endpoints (08 §3.1),
but clients MUST tolerate it.

### 7.2 Tickets (`server/coord/netmap.go:73-119,240-282`)

`tickets` = `SignedTickets` over
`{src_node: self.id, src_key: self.wg_pubkey, dsts: [peer.wg_pubkey for every peer in
peers, reply-only included, in peer order] (always an array), issued: map.issued, expires:
lease_expires}`, signed with the coordinator's ticket key (07 for format and use). Omitted
if the coordinator has no ticket key (stores that predate relays and have not run the
relay migration), and in quarantined maps.

**New in v0.5.8: `relay_tickets`**, an object keyed by relay **name** with one
`SignedTickets` for each relay in `relays`: the same payload with `relay` = that relay's
node id and `dsts` = only the peers whose tranche the relay serves (all peers when its
`serves` is empty), in peer order (always an array). A relay shown such a bundle learns only
the peers it may carry traffic for, and refuses a bundle that names another relay (07, 08;
findings #38, #103). The all-peers `tickets` bundle (no `relay` field) is still sent, for
relays and clients from before v0.5.8; a v0.5.8+ client registers at a relay with that
relay's bundle when the map has one, else with `tickets` (§12.3). Omitted when there is no
relay or no ticket key.

Tickets and the map are signed only once the coordinator knows the map will be sent
(informative; 03 §5.4). **Since v0.5.11** the public ticket key the bundles will be signed
with is part of the map digest (03 §5.4), so rotating the ticket key (08) sends every node a
new map with bundles under the new key.

`revoked_serials` is used by v0.5.12 clients only to refuse relay TLS certificates (§12.3);
peers are authenticated by their WireGuard keys, not certificates, so the list does not
affect peer configuration. (No v0.2.x client uses the list.)

### 7.3 Quarantined maps

Summarized from §4: `quarantined: true`, `peers: []`, `inbound: []`,
`dns: [self record]`, `search_domains: []`, no `relays`, no `tickets`, no `relay_tickets`;
`self` (including `public_addr`), `revoked_serials`, `mesh_ranges` and `dns_upstreams` are
filled normally.

### 7.4 Peers without live state

After a coordinator restart, a peer that has not yet synced appears (if visible) with no
`endpoints`, `pq_port: 0`, no `ssh_port`, no `client_version`, no `instance`; and, since
neither side of §5.2's condition can hold without live state, a reply-only peer's entry is
full again (name, FQDN, tranche) unless `-withhold-from-old-clients` is set. Its own sync
then changes the live state and every node receives an updated map (03 §5.4). Since v0.5.8
the coordinator holds back maps for nodes that already hold one for the first 5 s after it
starts, so that they get one map instead of one per reporting peer
(`server/coord/coord.go:184-187`, `server/coord/nodeapi.go:246-253`).

### 7.5 Expiry by the clock (new in v0.5.6; `server/coord/coord.go:404-438`, `core/policy/policy.go:158-184`)

Maps are built for the moment they are sent, and a node gets a new one only when the map
version changes. So that the destination stops accepting when a grant ends by time alone,
the coordinator MUST bump the map version (waking every sync long-poll) at each instant at
which one of these passes: a pinhole's `expires_at`, an active route's `review_at`, an
active node's `key_expires_at`. (Until v0.5.5 the destination kept its inbound rule until
some unrelated change or its lease, up to 24 h.) Upstream also wakes the relay and gate
configuration long-polls then (08, 11). Expiry of a listed certificate changes
`revoked_serials` in the next map that is built but does not by itself make one.

### 7.6 Maps that change nothing (v0.5.7, v0.5.8; informative)

Since v0.5.7 the coordinator does not re-send a node a map whose content, apart from
`version`, `issued`, `lease_expires` and the ticket signatures, equals the one it last sent
that node, until half of that map's lease has passed; then it sends it anew (which renews
the lease on an idle mesh). Since v0.5.8 map builds per node are paced. Both are specified
with the sync endpoint: 03 §5.4. A client needs nothing new
for either: `version` may now skip values, and a 204 means "keep what you hold".

---

# Part B — Wire schema

## 8. `NetMap` JSON (`core/api/api.go:272-353,459-550`)

The decoded `payload` of a `SignedNetMap` (03 §5.6). Additions since v0.5.0, all optional
fields that older clients ignore: `mesh_ranges` (v0.5.7); `relay_tickets`, `Relay.serves`,
`Tickets.relay`, `Peer.mlkem_static_sha256`, `Peer.instance` (v0.5.8); `Peer.caps` (v0.5.11).
Since v0.5.11 `search_domains` is ordered for trying (§5) and `Relay.serves` names only
tranches the node sees (§7.1). Two changes are not
additive: `Peer.mlkem_static_pubkey` may be absent (only toward clients that asked for it,
§5.3), and a reply-only peer's descriptive fields may be empty (§5.2). Clients MUST ignore
fields they don't know.

### 8.1 `NetMap`

| JSON | Type | Presence | Meaning |
|---|---|---|---|
| `version` | uint64 | always | map version (03 §5.5) |
| `issued` | time | always | build time (UTC); clients reject maps older than the current one (§10) |
| `lease_expires` | time | always | `issued + 24 h`; fail closed after this |
| `mesh_domain` | string | always | e.g. `"mesh.example.net"` |
| `self` | `Self` | always | |
| `peers` | []`Peer` | always (array) | |
| `inbound` | []`InboundRule` | always (array) | new connections this node accepts |
| `dns` | []`DNSRecord` | always (array) | names this node may resolve; since v0.5.1 also overrides of names outside `mesh_domain` (§5.1) |
| `search_domains` | []string | always (array) | tranche zones this node can see (plus `mesh_domain` when it receives a record directly under it, §5.1); since v0.5.11 own tranche first, then by level and name, `mesh_domain` last (§5) |
| `dns_upstreams` | []string | omitempty | **new in v0.5.0**: `"ip:port"` resolvers for non-mesh names, in order, before the node's own (§14.3); absent: the node keeps its own resolvers. Sent to every node, quarantined ones included |
| `revoked_serials` | []string | omitempty | lowercase hex serials (§4) |
| `quarantined` | bool | omitempty | node may only talk to the coordinator |
| `relays` | []`Relay` | omitempty | |
| `mesh_ranges` | []Prefix | omitempty | **new in v0.5.7**: the mesh's address ranges (the deployment's `mesh_cidr`). The client routes them to the mesh interface while the tunnel is up and, from v0.5.8, accepts mesh addresses only inside them (§11) |
| `tickets` | `SignedTickets` | omitempty | `{payload: base64, sig: base64}` (07); the bundle for any relay, all peers |
| `relay_tickets` | object: relay name → `SignedTickets` | omitempty | **new in v0.5.8**: one bundle per relay, naming it and listing only the peers it serves (§7.2) |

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
| `node_id` | string | always | |
| `name`, `fqdn`, `tranche` | string | always | `""` in a bare reply-only entry (§5.2, v0.5.8) |
| `wg_pubkey` | bytes (base64) | always | 32-byte Curve25519 key |
| `mlkem_static_pubkey` | bytes (base64) | omitempty (was: always) | ML-KEM-768 encapsulation key (1184 bytes); absent exactly when `mlkem_static_sha256` is present |
| `mlkem_static_sha256` | bytes (base64) | omitempty | **new in v0.5.8**: SHA-256 (32 bytes) of the peer's ML-KEM key, in place of the key (§5.3, §10.1) |
| `instance` | string | omitempty | **new in v0.5.8**: the peer's session token (§5.4, §12.5); only for peers with `may_open: true` |
| `mesh_ip4` | Addr | always | |
| `mesh_ip6` | Addr | omitzero | |
| `endpoints` | []AddrPort | omitempty | candidates, preference order (§6.3) |
| `pq_port` | uint16 | always | peer's PQ port; 0 = unknown (always 0 in a bare entry) |
| `ssh_port` | uint16 | omitempty | peer's managed sshd port |
| `client_version` | string | omitempty | peer's last reported release (sanitized, §5) |
| `may_open` | bool | always | self may open connections to this peer |
| `ports` | []PortRange | omitempty | ports self may open (informational; the peer enforces) |
| `caps` | []string | omitempty | **new in v0.5.11**: wire forms self may use with this peer, `punch2` and `pq-large-fragments` (§5.5); unknown names ignored |

### 8.4 `InboundRule`, `DNSRecord`, `Relay`, `RelayEndpoint`, `PortRange`

| Type | JSON fields |
|---|---|
| `InboundRule` | `peer` (node id, diagnostics only), `sources` ([]Prefix, always), `ports` ([]PortRange, always) |
| `DNSRecord` | `name` (FQDN, no trailing dot), `addr` (Addr) |
| `Relay` | `name`, `node_id`, `identity`, `priority` (uint32), `endpoints` ([]RelayEndpoint, no omitempty → `null` if nil), `serves` ([]string, omitempty; **new in v0.5.8**: tranche names the relay carries traffic for, absent = all; since v0.5.11 only those the node sees, §7.1) |
| `RelayEndpoint` | `transport` (`"udp"` \| `"tls"`), `host` (name under `relay_domain` or IP literal), `port` (uint16) |
| `PortRange` | `proto` (`"tcp"` \| `"udp"`), `from`, `to` (inclusive, uint16) (`core/model/model.go:524-529`) |
| `Tickets` (payload of `SignedTickets`) | `src_node`, `src_key`, `dsts` ([]bytes), `issued`, `expires`, `relay` (string, omitempty; **new in v0.5.8**: node id of the one relay the bundle is for, absent = any) — see 07 |

### 8.5 Example (node `vps` in tranche `cloud`, default policy, every node on v0.5.8 or later)

```json
{
  "version": 1796353445123,
  "issued": "2026-12-04T03:04:05.123456Z",
  "lease_expires": "2026-12-05T03:04:05.123456Z",
  "mesh_domain": "mesh.example.net",
  "self": {
    "node_id": "b7q2…vps", "name": "vps", "fqdn": "vps.cloud.mesh.example.net",
    "tranche": "cloud", "tranche_level": 1, "exposed": false, "owner": "alice",
    "mesh_ip4": "10.97.0.1", "prefix4": "10.97.0.0/16",
    "key_expires_at": "2027-06-02T03:04:05.123456Z", "public_addr": "203.0.113.7"
  },
  "peers": [
    {
      "node_id": "a1x9…mac", "name": "", "fqdn": "", "tranche": "",
      "wg_pubkey": "AAAA…AAA=", "mlkem_static_pubkey": "…",
      "mesh_ip4": "10.96.0.1", "pq_port": 0,
      "may_open": false,
      "caps": ["punch2", "pq-large-fragments"]
    },
    {
      "node_id": "c4m0…web", "name": "web", "fqdn": "web.edge.mesh.example.net", "tranche": "edge",
      "wg_pubkey": "…", "mlkem_static_sha256": "…(32 bytes)…",
      "instance": "5f0c2a91d3b47e68",
      "mesh_ip4": "10.98.0.1",
      "endpoints": ["192.168.1.10:41820", "198.51.100.20:62011", "198.51.100.20:41820"],
      "pq_port": 41821, "ssh_port": 41822, "client_version": "v0.5.12",
      "may_open": true,
      "ports": [{"proto": "tcp", "from": 1, "to": 65535}, {"proto": "udp", "from": 1, "to": 65535}],
      "caps": ["punch2", "pq-large-fragments"]
    }
  ],
  "inbound": [
    {"peer": "a1x9…mac", "sources": ["10.96.0.1/32"],
     "ports": [{"proto": "tcp", "from": 1, "to": 65535}, {"proto": "udp", "from": 1, "to": 65535}]}
  ],
  "dns": [
    {"name": "vps.cloud.mesh.example.net", "addr": "10.97.0.1"},
    {"name": "web.edge.mesh.example.net", "addr": "10.98.0.1"},
    {"name": "ads.example.com", "addr": "0.0.0.0"}
  ],
  "search_domains": ["cloud.mesh.example.net", "edge.mesh.example.net"],
  "dns_upstreams": ["8.8.8.8:53", "8.8.4.4:53", "1.1.1.1:53", "1.0.0.1:53"],
  "relays": [
    {"name": "aws", "node_id": "r5t…", "identity": "aws.relay.mesh.example.net", "priority": 10,
     "endpoints": [{"transport": "udp", "host": "aws.relays.example.net", "port": 443}],
     "serves": ["cloud", "edge"]}
  ],
  "mesh_ranges": ["10.96.0.0/12"],
  "tickets": {"payload": "…", "sig": "…"},
  "relay_tickets": {"aws": {"payload": "…", "sig": "…"}}
}
```

(`mac` (core) may open connections to `vps` but not the reverse: both send a session token,
so its entry is bare. `web` is a userspace-datapath node behind an endpoint-independent NAT
that reported `mapped: ["198.51.100.20:62011"]` from `198.51.100.20`; its ML-KEM key was in
the map `vps` already holds, so this map names it by hash. Relay `aws` serves `cloud` and
`edge` only, so its bundle in `relay_tickets` lists `web`'s key but not `mac`'s, while
`tickets` lists both. Both peers carry both `caps`: `mac`'s entry is bare, and `web` sends a
session token and reports a release from v0.5.8 on. `serves` would leave out a tranche
neither `vps` nor a peer with a full entry is in (v0.5.11); `cloud` and `edge` are both
visible here. `search_domains` starts with `vps`'s own tranche. `ads.example.com` is an
operator override that blocks the name.
Field order is that of Go's `encoding/json` for the structs: `mesh_ranges` follows
`relays`.)

Quarantined example (compact):

```json
{"version":4190,"issued":"2026-11-20T04:00:00Z","lease_expires":"2026-11-21T04:00:00Z","mesh_domain":"mesh.example.net","self":{"node_id":"b7q2…vps","name":"vps","fqdn":"vps.cloud.mesh.example.net","tranche":"cloud","tranche_level":1,"exposed":false,"owner":"alice","mesh_ip4":"10.97.0.1","prefix4":"10.97.0.0/16","key_expires_at":"2027-05-19T03:04:05.123456Z","public_addr":"203.0.113.7"},"peers":[],"inbound":[],"dns":[{"name":"vps.cloud.mesh.example.net","addr":"10.97.0.1"}],"search_domains":[],"dns_upstreams":["8.8.8.8:53","8.8.4.4:53","1.1.1.1:53","1.0.0.1:53"],"revoked_serials":["3f9a…"],"quarantined":true,"mesh_ranges":["10.96.0.0/12"]}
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
| vps | mac | ∅ (ceiling) | all | **false** (reply-only) | no |
| vps | web, web2 | all | ∅ | true | yes |
| web | mac, vps | ∅ | all | false | no |
| web | web2 | all | all | true | yes |
| zp | anyone | ∅ | ∅ | — no peers | — |

Search domains (v0.5.11 order, §5): mac → `core.…, cloud.…, edge.…` (until v0.5.10 `cloud.…,
core.…, edge.…`); vps → `cloud.…, edge.…`; web → `edge.…`.
Policy-test vectors (`Check(src,dst,"tcp",443)`): mac→vps allowed; mac→web allowed;
vps→mac `ceiling`; web→vps `ceiling`; web→web2 allowed; zp→zp2 `ceiling`; zp→web
`ceiling`; vps→bobvps `owner-scope` (`core/policy/policy_test.go:47-69`).

With every node on v0.5.8 or later the reply-only entries (mac in vps's map; mac and vps in
web's) are bare (§5.2). Gate tranche (v0.5.8, `core/policy/policy_test.go:115-161`): add
tranches `iot` (level 4) and `gate2` (level 5, gate) with svc's nodes `cam` and `zp3`, and
the policy `* → * all`: `Grants(zp, x)` is still ∅ for x ∈ {cam, zp3, zp2, web, mac}
(`Check`: `ceiling`), while web→cam is allowed; a pinhole `zp → cam tcp/554` grants
nothing; a route `zp → cam tcp/8080` grants exactly `[tcp 8080-8080]`; the same route
grants nothing once zp is moved to a non-gate tranche.

### 9.2 Pinhole `edge → vps tcp/9090` (expires in 1 h)

`Grants(web, vps)` = owner(all) ∩ pin(tcp 9090) = `[tcp 9090-9090]`. web's map lists vps
with `may_open: true`, `ports: [tcp 9090-9090]`, a DNS record for vps and search domain
`cloud.…`; vps's map lists web (`may_open: true`, ports all) **and** an inbound rule from
web for `[tcp 9090-9090]`. tcp/9091 stays closed (`ceiling`). If the pinhole pointed at
bobvps instead, web→bobvps is denied at `owner-scope` (no rule grants alice bob's node).
At `expires_at` the pinhole stops counting (`core/policy/policy_test.go:71-90`); the next
map vps applies drops the inbound rule and — new in v0.3.0 — cuts web's established
connections to tcp/9090 on vps (§13.1 rule 6).

### 9.3 Route `gate tranche → web tcp/8080`, active, review in 1 h

`Grants(zp, web)` = (∅ ∪ route) ∩ (∅ ∪ route) = `[tcp 8080-8080]`, although no rule grants
svc anything on alice's node. zp's map: peer web, `may_open: true`, `ports: [tcp 8080]`,
DNS record `web.edge.…`, search domains `gate.…, edge.…` (own tranche first since v0.5.11);
no inbound rule. web's map:
peers zp and zp2 as reply-only (`may_open: false`, no DNS; bare per §5.2) with inbound rules
`[tcp 8080-8080]` from each; zp→web tcp/8081 denied. A disabled route grants nothing
(`core/policy/policy_test.go:92-109`).

### 9.4 Group rule `group:ops → user:bob [tcp 22, tcp 8000-8100]`

`Grants(vps, bobvps)` = `[tcp 22-22, tcp 8000-8100]` (two ranges, tcp/8101 denied).
`Grants(bobvps, vps)` = ∅ (no rule targets alice's nodes for bob), so bobvps sees vps as
reply-only with an inbound rule for those ports (`core/policy/policy_test.go:163-173`).

### 9.5 Inactivity and restriction

- vps quarantined: every pair involving vps is ∅; vps disappears from all maps, its node
  certificate serial (and its unexpired service certificate serials) appear in everyone's
  `revoked_serials`, and vps's own map is the quarantined form
  (`server/coord/relay_test.go:803-821`, `server/coord/limits_test.go:211-234`).
- mac's `key_expires_at == now`: mac is not active (strict `now < key_expires_at`).
- mac `restrict_scope = "tranche:edge"`: mac→vps ∅ (step `restriction`), so vps is no
  longer in mac's map at all (vps→mac is ∅ by ceiling); mac→web still all.
- mac `restrict_scope = " , "` (blanks only): mac may open nothing; `restrict_scope = "*"`
  or `"*,tranche:edge"`: `*` is ignored, so nothing, respectively only edge (v0.5.8).
- alice suspended: all of alice's nodes are inactive
  (`core/policy/policy_test.go:175-210`).
- `node demote web cloud` (web moves edge → cloud): web's old node certificate and its
  service certificates move to `revoked_certs` and stay in every map's `revoked_serials`
  until they expire, although web itself stays active (`server/hostctl/commands.go:356-381`).

### 9.6 Managed SSH port (`server/coord/coord_test.go:750-809`)

Policy: `user:alice → tranche:cloud [tcp 22] ssh_as [alice]` and
`user:alice → tranche:edge [tcp 443]`. vps and web report `ssh_port: 41822`.
mac's map: vps `ports = [tcp 22-22, tcp 41822-41822]`, `ssh_port: 41822`; web
`ports = [tcp 443-443]` (no 22, so no 41822). vps's map (after vps reports 41822): inbound
rule from mac includes `tcp 41822`. An `ssh_port` of 0 or 22 adds nothing.

### 9.7 Endpoint candidates (`server/coord/relay_test.go:570-653`, `server/coord/limits_test.go:657-686`)

vps (cloud) syncs from `203.0.113.9` and reports `wg_port: 51820` and
`endpoints: ["192.168.1.10:51820", "127.0.0.1:9", "0.0.0.0:51820", "[fe80::1]:51820", "10.0.0.5:51820"]`;
loopback, unspecified and link-local are discarded at sync (§6.1), leaving
`own = ["192.168.1.10:51820", "10.0.0.5:51820"]`. mac (active, may open to vps) reports
observations of vps at `198.51.100.66:41820` (an address vps never reported),
`203.0.113.9:40000` (vps's public address, a port it never reported), `127.0.0.1:9`
(unusable) and `203.0.113.9:41000` (twice). vps's candidates in mac's map:

| vps reports | candidates |
|---|---|
| `nat: "endpoint-independent"`, `mapped: ["203.0.113.9:41000"]` | own, `203.0.113.9:41000`, `203.0.113.9:51820` |
| `nat: "endpoint-independent"`, `mapped: ["198.51.100.66:41820"]` (not its sync address) | own, `203.0.113.9:51820` |
| `nat: "unknown"`, `mapped: ["203.0.113.9:41000"]` | own, `203.0.113.9:51820`, `203.0.113.9:41000` (the mapping mac confirms, last) |
| the same, without mac's observation of `:41000` | own, `203.0.113.9:51820` |
| `nat: "symmetric"`, `mapped: ["203.0.113.9:4000", "203.0.113.9:4001"]` | own, `203.0.113.9:51820` |

A kernel-datapath vps reports no `mapped` and gets the second-to-last row. An observation
of vps by bobvps (which has no grant either way with vps) is ignored. Reported endpoints
`[2001:db8::1%eth0]:51820`, `[fe80::1%en0]:51820`, `[::1]:51820` and `10.97.0.9:51820` (inside
`mesh_cidr` `10.96.0.0/12`) never reach a peer's map. If ten permitted observers each
confirm three addresses of vps, idx takes the first address of each observer in observer-id
order, then second addresses, until 8 are taken; no observer's third address is ever used.

---

# Part C — Client

## 10. Accepting a map

Verification and persistence are in 03 §5.6 and §6.2. A client applies every accepted map
in full (no diffing at the protocol level). A v0.5.12 client MUST NOT apply a map unless all
of the following hold (`takeMap`, `client/daemon/sync.go:312-354`):

1. The signature verifies with the pinned coordinator key **and `self.node_id` equals the
   node's own id**; otherwise: "received a network map not signed by the pinned coordinator
   key; ignoring it".
2. Its `issued` is not earlier than the `issued` of the map the client currently holds,
   except after a corrected forward clock jump (below) (since v0.3.0, finding #10): a
   correctly signed but older map replayed within its lease could otherwise undo a
   quarantine, a revocation or a narrowed rule. Such a map is reported as an error
   ("received a network map issued …, older than the current one …"); a map with an equal
   `issued` is accepted. `version` is not compared (`newerMap`,
   `client/daemon/sync.go:356-372`). Since v0.4.0: if the held map's `issued` is more than
   5 minutes ahead of the client's clock, a map whose `issued` is within 5 minutes of the
   client's clock replaces it (a replay can't be fresher than its original).
3. **New in v0.5.8:** every peer has an ML-KEM key after hashes are resolved (§10.1).

A map that fails 1–3 is neither applied nor persisted; the map held stays in force. After a
failure of 1 or 2 the client syncs again after the error backoff (03 §6.1), not at once.

"The map it currently holds" is, in order: the last map applied in this session; at session
start, the persisted map, if the pinned key signed it. **Changed in v0.5.7/v0.5.8:** a
persisted map whose lease is over (or that names an ML-KEM key by a hash the client has no
key for) is applied in its *closed form* (§12.6) instead of being dropped, so that the
node's address, the mesh ranges and the DNS setup are in place before the coordinator
answers (`applyStored`, `client/daemon/daemon.go:554-585`). A closed form has a zero
`issued`, so any verified map replaces it. The two other transitions to the closed form are
lease expiry and a 401 from sync (§12.6).

**Interop note (coordinator clock):** if the coordinator's clock steps backwards, v0.5.12
nodes ignore every new map until the coordinator's `issued` passes the held one, or until
the held map's lease expires (then the closed form resets the comparison). Each ignored map
is followed by a new sync after the error backoff (1 s doubling to 60 s, 03 §6.1); v0.3.x
clients re-synced at once, in a tight loop. v0.2.x clients have no such check.

### 10.1 ML-KEM keys named by hash (new in v0.5.8)

A client that lists `kem-hash` in its sync `caps` (v0.5.8+ clients always do,
`client/daemon/sync.go:159-163`) MUST keep the ML-KEM key of every peer of the map it
holds, by node id, across maps **and across restarts** (upstream stores them beside the
signed map, 12), because a later map, and the persisted signed map itself, may carry
`mlkem_static_sha256` in place of the key. On each verified map
(`client/control/control.go:325-368`, `core/api/api.go:220-238`):

1. For each peer without `mlkem_static_pubkey` and with `mlkem_static_sha256`: use the kept
   key for that `node_id` **only if its SHA-256 equals the given hash**. A client MUST NOT
   use a kept key whose hash differs, and MUST NOT take a key from anywhere but a verified
   map.
2. If any peer is still without a key: do not apply or persist the map; keep the map held;
   sync again with `need_kem: true` and the `known_version` actually held. The coordinator
   then answers with every key in full. If that answer still lacks keys, report an error
   and retry with the error backoff (`client/daemon/sync.go:246-257`).
3. Otherwise the map is complete. The kept set becomes exactly the keys of this map's
   peers (keys of nodes that are no longer peers are forgotten; if such a node returns, the
   coordinator sends its key again because the previous map didn't list it, §5.3).

A client that does not list `kem-hash` always receives full keys and needs none of this.

## 11. Mesh address and mesh ranges (`client/daemon/apply.go:254-279`)

**Mesh ranges (v0.5.7; validation tightened in v0.5.8).** From the map's `mesh_ranges` the
client uses those that are valid, canonical (`p == p.Masked()`), `/8` or longer, and lie
wholly inside one of `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`; at most
the first **8** such (`meshRanges`, `client/daemon/daemon.go:753-772`). (v0.5.7 checked only
that a range's first address is private, so `192.168.0.0/13` passed.) A client MUST ignore
every other range: each becomes a route into the tunnel, and a wrong one would take traffic
that was never the mesh's. The accepted ranges are routed to the mesh interface on every
apply, **including the closed form**, for as long as the tunnel is up (05), so that traffic
to a mesh address the node has no peer for (lease over, quarantine, a peer that left) is
dropped at the interface instead of leaving in clear by another route (finding #28).

**Addresses outside the ranges (new in v0.5.8, finding #111).** A client MUST treat as
absent every mesh address in a map that is not inside an accepted range:

- `self.mesh_ip4`: not assigned (the address held before, if any, stays);
- a peer's `mesh_ip4` / `mesh_ip6`: left out of its `AllowedIPs`; a peer left with no
  address is **not configured at all** (no WireGuard peer, no PQ peer, no path, no relay
  use).

The rest of the map is applied. Upstream reports the ignored addresses in status ("the
network map names addresses outside the mesh's private ranges, which are ignored: …") and
logs them once per distinct set. Consequently a map without usable `mesh_ranges` gives a
v0.5.8+ client no address and no peers (see the interop note in §3).

**Addresses held twice (new in v0.5.11).** A mesh address belongs to one node. If the map
gives one address to two or more peers, or to a peer and to `self` (`mesh_ip4` or
`mesh_ip6`), a client MUST leave out **every** peer that holds it (a peer is left out when any
of its in-range addresses is held twice), exactly as a peer without an address: packets from
that address couldn't be told apart, and the two datapaths would disagree on where packets to
it go (the kernel's last peer, the userspace device's first). `self` keeps its address.
Upstream names the peers left out in status ("the network map gives one mesh address to more
than one node; left out: peer <id>'s address <addr>", after the outside-ranges text, `; `
between) and logs them once per distinct set (`client/daemon/apply.go:311-331,352-355,466-484`).
A correct coordinator never sends such a map (IP allocation, 13); clients before v0.5.11
configure both peers.

**Address.** If `self.mesh_ip4` is valid, inside the ranges and differs from the current
interface address, the client sets it on the mesh interface (as a /32 host address; 05)
and makes it the inbound filter's only local address (§13.1 rule 1). The previous address
is not removed from the interface, but connections to it are cut (§13.1 rule 7).

## 12. Peers (`client/daemon/apply.go:280-464`)

### 12.1 Which peers

If the lease is valid (§12.6) and `quarantined` is false, **every** entry in `peers`
(reply-only and bare entries included) that has at least one mesh address inside the mesh
ranges (§11), and (v0.5.11) no such address that another peer or `self` also holds (§11),
MUST be configured as a WireGuard peer; otherwise **no** peer is configured
and relays are released. Peers not in the map MUST be removed (and their PSKs forgotten). A
client MUST NOT configure WireGuard peers that are not in the map.

Per peer:

- `AllowedIPs` = `[mesh_ip4/32]` plus `[mesh_ip6/128]` if present, each only if inside the
  mesh ranges. Nothing else (no subnet routes, no exit nodes). The client routes exactly
  these prefixes to the mesh interface (05).
- Preshared key: the current PQ-derived PSK if one exists, else a fresh **random**
  placeholder (never all-zero) until the PQ exchange completes (06).
- Persistent keepalive (**changed in v0.5.8**): 25 s only if none of this host's (first 8)
  local addresses is a public global unicast address ("behind NAT") **and** the map lets
  that peer open connections to this node: some inbound rule names the peer's node id in
  `peer`, or has one of the peer's mesh addresses in `sources`. Otherwise off. (v0.5.0 sent
  keepalives to every peer when behind NAT.) (`client/daemon/apply.go:49-92,303-310,393-396`)
- `may_open` and `ports` do **not** change the WireGuard configuration; they are shown in
  status only. Direction is enforced by the *peer's* inbound filter.

### 12.2 PQ peers

Each peer is also handed to the PQ exchange with its ML-KEM key and an endpoint list:
`(addr of each usable candidate (§12.4), pq_port)` if `pq_port ≠ 0`, deduplicated, **then**
the relay virtual PQ address (`pqEndpoints`, `client/daemon/apply.go:134-153`). **Changed in
v0.5.8:** the relay path used to be first; it is now last and is never the only address
tried while the peer has others (06). A bare entry (§5.2) has `pq_port` 0, so the relay
path is its only PQ address until the peer's own messages show where it is.

Wire-form gates (`peerSince`, `capsAware`, `peerHas`, `client/daemon/apply.go:94-132,389,399`):

- The v1 exchange was **removed in v0.5.5**: every peer gets the v2 exchange whatever its
  `client_version` (06). Every Init is authenticated; unauthenticated Inits are refused
  since v0.5.8 (06).
- **New in v0.5.8:** the larger PQ fragments (06) and tagged punch probes (`Punch2`, 07) are
  used only toward a peer known to take them.
- **Changed in v0.5.11:** if **any** peer in the map carries `caps` (§5.5), the client uses
  the two-fragment PQ form toward exactly the peers whose `caps` list `pq-large-fragments`,
  and Punch2 toward exactly those that list `punch2`; a peer without `caps` in such a map gets
  the old forms. If **no** peer carries `caps` (a coordinator before v0.5.11, or a map in
  which every peer is on an old client), the v0.5.8 rule applies: both forms toward a peer
  whose `client_version` parses as a release `vX.Y.Z` and is at least `v0.5.8`; an empty or
  unparseable version, including `dev`, gets the old forms. Under the v0.5.8 rule a bare
  entry, which has no version, is always spoken to in the old forms; under `caps` it gets the
  new ones (the coordinator gives bare entries both, §5.5).
- A client SHOULD read `caps` this way: it is how a v0.5.11 or later coordinator tells it
  that a reply-only peer, or a peer on a non-release build, takes the new forms. A client
  that applies only the version rule still interoperates for PQ (every client accepts both
  fragment forms, 06 §6.1), but toward a bare peer it sends the old Punch, which a v0.5.12
  peer that has `punch2` for it drops (`client/relaynet/magicsock.go:234-243`, 07 §10.1):
  only the v0.5.12 side's probes then open a direct path.

### 12.3 Relays and tickets

With a valid, non-quarantined map, `relays`, `tickets` and `relay_tickets` are passed to
the relay manager (07); otherwise it is given none (`client/daemon/apply.go:430-438`).
**New in v0.5.8:** a client registers at a relay with `relay_tickets[<relay name>]` when the
map has one, else with `tickets`; and it sends to a peer through a relay only if the
relay's `serves` is absent or contains the peer's `tranche`. A peer whose `tranche` is
empty (a bare entry) may be carried by any relay (`client/daemon/apply.go:382-392`; details
in 07).
Since v0.3.0: when connecting to a relay over TLS, after the normal chain and name checks,
the client MUST refuse the relay's certificate if its serial (lowercase hex) is in the
current map's `revoked_serials` (`client/daemon/wiring.go:253-260`,
`client/relaynet/relaynet.go:515-523`). Relay deliveries whose source key is not a current
peer are dropped (07).

### 12.4 Endpoint choice (`client/daemon/apply.go:288-302,387-388,423-429`, `client/relaynet/paths.go:396-489`)

**Usable candidates (v0.5.7; extended in v0.5.11).** From `peer.endpoints` the client drops
entries that are invalid, have port 0 or an IPv6 zone, or (after unmapping) are unspecified,
multicast, loopback, link-local or inside the mesh ranges, and **since v0.5.11** also those in
the relay path prefix `fd73:7562:7370::/48` (the virtual addresses that stand for a peer
"through a relay", 07), in `0.0.0.0/8`, or equal to `255.255.255.255`; then it deduplicates
(`usableEndpoints`, `client/daemon/daemon.go:774-805`). The path manager also drops relay
virtual addresses from every candidate list it is given (`dedupe`,
`client/relaynet/paths.go:378-388`). A client MUST NOT use a mesh address, or (v0.5.11) an
address in the relay path prefix, as a WireGuard or PQ underlay endpoint: a peer that listed
another peer's virtual relay address as its own endpoint would otherwise have this node send
its traffic for it to that other peer through the relay. It SHOULD drop `0.0.0.0/8` and the
limited broadcast address as well. (The v0.5.12 coordinator already filters all of these,
§6.1; the client check covers older or other coordinators.)

**Order of use (rewritten in v0.5.8; replaces v0.5.0's `pickEndpoint`).** The usable
candidates are arranged for this node, with *Subnets* = this host's local prefixes (the up,
non-loopback interfaces' prefixes excluding link-local, loopback, `100.64.0.0/10` and IPv4
`/32`; `client/daemon/daemon.go:839-861`) and *Public* = `self.public_addr` plus the
addresses of this node's own relay-observed mappings (userspace datapath):

- *private* := RFC 1918 / ULA / `100.64.0.0/10`; *sameNAT* := some candidate's address is
  in *Public*; *hasV6* := this host has a global, non-private IPv6 address.
- Dropped: loopback, link-local, unspecified, multicast; a public IPv6 candidate when
  `!hasV6` and it is not on a local subnet; a private candidate that is neither on a local
  subnet nor behind the same NAT.
- Order: **first** the private candidates on a local subnet when `sameNAT` or *Public* is
  empty, then private candidates behind the same NAT on another subnet; **then** the public
  candidates in the map's order; **last** private candidates on a local subnet when this
  node has a different public address (more likely someone else's network with the same
  numbers).

The first **4** of that list are walked (if that leaves out IPv4 or IPv6 entirely, the last
place goes to the best candidate of the missing family); the first 8 are punched toward.
The initial WireGuard endpoint is the currently selected path if any, else the first of
the walk, else the relay path. Path walking, relay fallback and authenticated punching are
specified in 07. On the kernel datapath an existing peer's endpoint is only overwritten by
a new map if it has had no handshake for 3 min or has no endpoint (roaming wins), and an
endpoint with a zone or an unspecified address is never set
(`client/datapath/kernel.go:366-378`).

Vectors (`client/relaynet/paths_traffic_test.go:325-401`), for a peer listed as
`[192.168.1.10:41820, [2001:db8:1::a]:41820, [2001:db8:1::b]:41820, 192.168.64.1:41820,
203.0.113.5:51000, 203.0.113.5:41820]`; the walk is:

| This node: *Public*; *Subnets* | Walk |
|---|---|
| `198.51.100.9`; `10.0.0.0/24` | `203.0.113.5:51000`, `203.0.113.5:41820` |
| `198.51.100.9`; `10.0.0.0/24`, `2001:db8:9::1/64` | `[2001:db8:1::a]:41820`, `[2001:db8:1::b]:41820`, `203.0.113.5:51000`, `203.0.113.5:41820` |
| `203.0.113.5` (same NAT); `192.168.1.77/24` | `192.168.1.10:41820`, `192.168.64.1:41820`, `203.0.113.5:51000`, `203.0.113.5:41820` |
| `198.51.100.9`; `192.168.1.77/24` | `203.0.113.5:51000`, `203.0.113.5:41820`, `192.168.1.10:41820` |

### 12.5 A peer whose daemon started over (new in v0.5.8; `client/daemon/apply.go:358-381,453-464`)

A node that restarts holds no PSKs and no WireGuard sessions, and toward peers it may only
answer it may have no address to start a new PQ exchange from (§5.2). So the side that can
open connections watches for the restart. A client MUST remember, per configured peer, the
last non-empty `instance` and the last non-empty `client_version` the map gave for it, and
when a later map carries a **different non-empty** value for either:

- start a new PQ exchange with that peer at once, replacing the PSK (06 §7.9), instead of waiting for its next rotation;
- when that PSK is installed, start the WireGuard handshake from this side, whichever of
  the two initiated the exchange.

A value seen for the first time, or an absent one, means nothing (the peer's own session
may be the newer one). The `client_version` rule exists for peers updated from a client
that sent no token (before v0.5.8): their first token says nothing, but their version
changed. The remembered values are dropped when the peer leaves the map.

### 12.6 Failing closed, and maps that could not be applied in full

**Lease (changed in v0.5.8, finding #126).** A map's lease is over when **either** clock
says so: the wall clock has reached `lease_expires`, **or** as much time as the lease had
left when the map was applied has passed since then, measured so that neither a wall clock
set back nor time asleep shortens it (upstream: the larger of the monotonic and the
wall-clock difference; `client/daemon/apply.go:210-225,241-245`, `core/wireguard/noise.go:54-64`). A client
MUST NOT keep peers past that because its wall clock was set back. The check runs when the
lease ends (a timer), not on a 30 s tick as in v0.5.0 (`client/daemon/maintain.go:45-77`).

**Closed form (v0.5.7, finding #28).** When the lease ends, on a 401 from sync (the
coordinator refuses the node's certificate; since v0.5.8 the sync loop keeps asking, 03),
and for a persisted map whose lease is over, the client applies
`{self, mesh_domain, search_domains, dns_upstreams, mesh_ranges}` of the map it held with no
peers, no inbound rules, no DNS records, no relays and a zero `issued`
(`closedMap`, `client/daemon/daemon.go:739-751`; `client/daemon/apply.go:184-208`). (v0.5.0
applied an empty map.) The effect a compatible client MUST reproduce: all peers and relay
registrations are removed; the mesh address and the routes for the mesh ranges stay, so
packets to mesh addresses are dropped at the mesh interface rather than routed elsewhere;
the mesh domain stays with the stub, which answers NXDOMAIN for every name in it; and the
short names of §14.4 are answered NXDOMAIN rather than forwarded. A quarantined map is
applied the same way for peers, relays, records and short names (its own header is kept).

**Retry (new in v0.5.8, finding #112).** Each step that configures the system (address,
mesh-range routes, peers, filter, DNS hook) reports failure; what failed is shown in status
and the whole map is applied again after 2 s, doubling to at most 5 min — at most 30 s
while failed closed, when what failed may be the removal of every peer
(`client/daemon/apply.go:20-28,227-252,539-570`). v0.5.0 logged the failure and waited for
the next map.

## 13. Inbound packet filter

### 13.1 Normative semantics (both datapaths)

Applies to packets **arriving from the mesh** (decrypted, on the mesh interface).
Outbound traffic is not filtered, except on cut connections (rule 6).

1. **Destination check (new in v0.3.0, finding #22).** A *new* connection MUST be admitted
   only if the packet's destination is the node's own mesh address (the `self.mesh_ip4` it
   has assigned; v0.5.12 assigns no IPv6 address, §11). Packets to any other address — other
   addresses of the host, containers or anything the host would forward to — MUST NOT open
   a connection, and nothing new arriving on the mesh interface may be forwarded (there are
   no subnet routes). (Datapath differences for packets of existing connections: §13.3.)
2. A packet belonging to a connection that this node opened, or that was already
   admitted and not revoked (rule 6), MUST pass (stateful connection tracking).
3. Otherwise it is a *new* connection; it MUST pass only if some inbound rule has a
   `sources` prefix containing the packet's source address **and** a `ports` range with
   the packet's protocol (`tcp`/`udp`) containing its destination port.
4. ICMP/ICMPv6 echo requests MUST pass from any source that has at least one inbound rule
   (any ports). **Since v0.5.2–v0.5.5** an echo this node sent admits only the matching
   echo *reply*, never the peer's echo requests or any other ICMP type: a ping to a peer (or
   an ICMP error this node sent it) MUST NOT open ICMP from that peer (§13.2).
5. Everything else MUST be dropped silently.
6. **Revocation (new in v0.3.0, finding #23).** When the inbound rules change, every
   tracked connection that a *peer* opened and that the new rules would not admit as new
   (rule 3/4, judged on its source address, protocol and destination port) MUST be cut:
   its further packets are dropped. Connections *this node* opened MUST NOT be cut. (v0.2.1
   kept all established connections until they idled out.) **A cut connection stays cut in
   both directions** (kernel datapath since v0.5.6, userspace since v0.5.8; finding #61):
   this node's own packets on the tuple (a server still answering, a retransmission, a
   keepalive) MUST NOT be sent into the tunnel and MUST NOT re-open the tuple as a
   connection of this node's, whose "replies" would then pass.
6a. **Across a daemon restart** the same holds: a connection admitted before the restart
   passes afterwards only if the rules now in force admit it (userspace: §13.2 "Carry-over";
   kernel: conntrack entries from peer sources this process has not judged yet are checked
   against the first rules it installs, §13.3).
7. When the node's mesh address changes, tracked connections to the old address MUST be
   cut.
8. Until the mesh address is set and the first map is applied, and whenever the applied
   rule list is empty, no new inbound connection is admitted.
9. **Linux, new in v0.5.6:** packets addressed to the mesh address that arrive on any
   interface other than the mesh interface and `lo` MUST be dropped. Linux answers for a
   local address on every interface, so a host on the same link as another interface could
   otherwise reach the mesh address with no policy applied. The kernel datapath's table
   carries the rule; the userspace datapath installs a table with only this rule, and if
   that fails the address is still set and the failure is shown in status (§13.3; 05).

Source spoofing is prevented by WireGuard `AllowedIPs` (a peer can only originate
packets from its own mesh addresses).

**Interop note (mixed versions):** the filter is destination-side, so these rules bind only
the receiving node. In a mesh with v0.2.x nodes, revocation (rule 6) and the destination
check (rule 1) protect only nodes from v0.3.0 on; connections into a v0.2.x node survive a policy
change until they idle out, and on a v0.2.x kernel node new connections from permitted
sources are still forwarded.

### 13.2 Userspace datapath (macOS; Linux behind NAT or TUN fallback) (`client/filter/filter.go`)

- Hook: every packet the OS sends into the tunnel is judged and recorded when it is read
  from the TUN (`OutboundAllowed`; a packet on a revoked tuple is dropped there, v0.5.8);
  every decrypted packet is checked (`Inbound`) before it is written to the TUN
  (`client/datapath/userspace.go:46-73`, `client/filter/outbound.go:5-21`). The datapath
  passes the mesh address to the filter on `SetAddress`
  (`client/datapath/userspace.go:126-134`); a new filter admits nothing until it has both a
  local address and rules (`client/filter/filter.go:112-115`).
- **Destination:** any inbound packet whose destination is not the local address is
  dropped — including packets that would match an existing flow
  (`client/filter/filter.go:402-405`). `SetLocal` removes every flow whose local address is
  no longer local (`client/filter/filter.go:131-143`).
- Flow key: `(protocol, remote addr:port, local addr:port)`. **ICMP/ICMPv6 echo (changed in
  v0.5.2–v0.5.5):** the 16-bit echo identifier (bytes 4–5 of the ICMP header) stands in the
  port slot of **whoever sent the request**, the other port being 0, so a ping from the
  peer and a ping to the peer are different flows and each admits only its own direction
  (`client/filter/filter.go:301-327`). (v0.5.0 put the identifier in both port slots for
  every ICMP type.) Each flow records whether the remote side opened it (*inbound*) and
  whether packets were seen from each side.
- **Lifetimes** (`client/filter/filter.go:44-70,335-350,450-473,564-575`), counted from the
  last packet **this node** sent on the flow (and from the admitting packet for a
  peer-opened flow): packets from the remote side never extend a flow (they can only end
  the *opening* state below).
  UDP **2 min**; ICMP echo **30 s**; TCP **15 min** while packets were seen one way only,
  and **24 h once packets were seen both ways (new in v0.5.8**; until v0.5.7 every TCP flow
  had 15 min, and an idle ssh or database connection was cut for good). TCP: a RST in
  either direction ends the flow at once (the RST itself passes inbound); the first FIN in
  either direction marks the flow *closing*: it expires **30 s** later, and since v0.5.8
  each further packet this node sends on it extends it by another 30 s (v0.5.0: never
  extended).
- **Peer-opened TCP before its handshake completes (new in v0.5.11):** a TCP flow the remote
  side opened with a SYN is *opening* and lives **60 s** past this node's last packet
  (`openingTimeout`) until the remote side sends a non-SYN packet after this node has sent
  something on the flow (the final ACK of the handshake); only then is it *established* and
  gets the 24 h lifetime (its expiry is moved out by the difference at that moment). Packets
  this node sends alone (SYN-ACK retransmissions, data) never make it established. A FIN
  still starts the 30 s *closing* lifetime. An opening flow is saved as not established
  (`est` false) across a restart. Until v0.5.10 such a flow counted as established as soon as
  this node answered, so a peer that sent SYNs and never completed a handshake held 24 h
  entries in the table. A compatible userspace filter SHOULD give a half-open peer-opened
  connection a short lifetime like this.
- **Outbound tracking:** an outbound TCP packet starts a flow only if it is a SYN without
  ACK or FIN (a reply to a dropped inbound packet must not open a hole); a new SYN on a
  tuple this node used before clears *closing* and "seen from the remote side". UDP
  packets start a flow. ICMP: only an echo **request** starts one; an echo reply without a
  flow, and any ICMP error this node sends, start nothing
  (`client/filter/filter.go:352-395`).
- **New inbound:** TCP requires SYN set and ACK, RST and FIN clear; a packet with no flow
  that is not such an opening is dropped. UDP datagrams matching a rule create a flow (so
  the reply direction and further datagrams pass). ICMP: only echo request (type 8 /
  ICMPv6 128) is admitted as new; an echo request on a tuple this node opened is judged as
  new and leaves the flow alone; an echo reply passes only on a live, unrevoked flow this
  node opened.
- **ICMP errors (changed in v0.5.2–v0.5.5):** ICMPv4 types 3, 11, 12 and ICMPv6 types 1–4
  pass only if the packet they quote parses, its destination is the error's source (the
  same peer), its source is a local address, and it belongs to a live, unrevoked flow
  (looked up as `(quoted protocol, quoted destination, quoted source)`); they change no
  flow. Every other ICMP type is dropped (`client/filter/filter.go:318-326,406-416`).
  (v0.5.0 dropped all ICMP errors.)
- **Re-check on a tracked tuple:** a TCP SYN (without ACK) on a tuple that has a
  peer-opened flow is judged against the rules as a new connection; if denied, the flow is
  removed and the SYN dropped (`client/filter/filter.go:434-449`).
- **Revocation** (`client/filter/filter.go:117-129`): on every `SetRules`, each peer-opened
  flow is re-judged with the new rules and marked *revoked* if they no longer admit it
  (and un-marked if they do again). A revoked flow is a tombstone: it passes nothing
  inbound except a fresh, allowed opening, and (v0.5.8) nothing outbound; this node's
  attempts to send on the tuple keep the tombstone alive (15 min from the last one) so it
  cannot be re-opened as an outbound flow. Flows this node opened are never revoked.
- **Carry-over across a restart (new in v0.5.2–v0.5.5; `client/filter/filter.go:145-227`,
  `client/datapath/userspace.go:30-32,86-94,189-196`).** On close the datapath writes the
  flow table to `<state dir>/flows.json` (0600); the next process reads and deletes it and
  takes it if it is at most **2 minutes** old, so a restart or update does not cut every
  connection into the node. Nothing is admitted on the file's word alone: every restored
  peer-opened flow starts *revoked* and passes nothing until the first `SetRules` has judged
  it against the current rules; flows to an address that is not local go with `SetLocal`;
  every flow keeps its expiry, and one further out than a flow of its kind can have is
  refused. File format (informative, private to the client):
  `{"at": time, "flows": [{"proto", "remote", "local", "exp", "inbound"?, "closing"?, "est"?, "until"?}]}`;
  `est` and `until` are new in v0.5.8, and `exp` is capped at 15 min from the save (with the
  real expiry in `until`) so that a daemon rolled back to before v0.5.8 takes the table.
- **Table limits** (`client/filter/filter.go:66-70,527-562`): at most **4096** flows per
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
  and the flow is gone 30 s + 1 s later; a peer sending ACKs every 1.5 min on a flow this
  node never answered loses it after 15 min, while local packets keep a flow; a local
  mid-stream ACK opens nothing
  (`client/filter/filter_test.go:187-245`).
- A SYN on a tracked tuple after the rules dropped tcp/22 is refused.
- Eviction: one remote address flooding the table holds at most 4096 flows and evicts only
  its own (oldest first); on a full table a new remote address is admitted.
- A non-first fragment drops.
- Save/restore and ICMP (`client/filter/filter_test.go:329-438,440`): restored peer-opened
  flows pass only after `SetRules` admits them; after this node pings edge, edge's echo
  request, timestamp request and forged errors drop, and only the matching echo reply
  passes.

### 13.3 Kernel datapath (Linux) (`client/datapath/kernel.go:498-636`, `client/netlink/nftables.go:178-236,606-776`, `client/netlink/conntrack.go:133-212`)

An nftables `inet` table named `subspace` is replaced atomically (one transaction:
add/delete/add table) when the rules or the mesh address change. **Since v0.5.8** it is not
re-installed when nothing changed: the client compares the table it last installed and the
kernel's ruleset generation (which moves with every commit to any table), and installs
again whenever either differs or the generation can't be read — so a ruleset flushed by
another program is put back at the next map. **Since v0.5.11** the client does not wait for
the next map: every **3 s**, and whenever status is asked for, it reads the ruleset
generation and installs the table again if the generation moved since its own last commit
(or the last attempt failed); a table found missing is logged and counted
(`checkTable`, `client/datapath/kernel.go:224-277`). Without the table every peer reaches
every port of the node, and the next map could be hours away. A compatible kernel-datapath
client SHOULD notice a removed table within seconds and put it back.

```
table inet subspace {
  set r<i>4 { type ipv4_addr; flags interval; elements = { <IPv4 sources of rule i> } }
  set r<i>6 { type ipv6_addr; flags interval; elements = { <IPv6 sources of rule i> } }
  chain input   { type filter hook input   priority 0; policy accept;
                  iifname "<if>" jump mesh
                  iifname != "<if>" iifname != "lo" ip daddr <mesh_ip4> counter drop }   (v0.5.6; per local address)
  chain output  { type filter hook output  priority 0; policy accept;
                  oifname "<if>" ct mark & 0x40000000 != 0 counter drop }               (v0.5.6)
  chain forward { type filter hook forward priority 0; policy accept;
                  iifname "<if>" ct state established,related accept
                  iifname "<if>" counter drop }
  chain mesh {
    ct mark & 0x40000000 != 0 counter drop                                              (v0.5.6)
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
no local address, so nothing new is admitted. On the **userspace datapath on Linux** a
table of the same name holds only the `input` chain with the guard rule of §13.1 rule 9
(`GuardOnly`; `client/datapath/kernel.go:77-114`).

**Cutting connections (changed in v0.5.6).** A connection the rules stopped allowing is cut
by setting bit 30 (`0x40000000`) of its conntrack mark, not by deleting the entry; the
table drops marked entries on input and on output, and the entry lives while either side
keeps sending. (Deleted, as v0.5.0 did, the entry came back with this node's own next
packet as a connection this node opened.) If the kernel can't mark, the client falls back
to deleting. A cut is due when `SetInbound` is called with rules that differ from the
previous call (deep equality) **or, since v0.5.8, when a peer source prefix appeared that
this process has not judged yet** (conntrack may hold its connections from before a daemon
restart, admitted by rules that are gone); it stays due until it has succeeded. The client
then dumps the conntrack table (all families, current network namespace) and marks every
entry whose original direction is *from* an address inside a prefix that some peer has had
as `AllowedIPs` in this daemon session (and not the node's own address), *to* the mesh
address, and which the current rules would not admit (same predicate as the userspace
filter, `filter.Allows`: ICMP/ICMPv6 from any source with a rule; TCP/UDP by destination
port). On a mesh address change the same dump marks entries from mesh sources to the old
address. Entries this node originated are never touched. Errors of the address-change cut
are ignored; errors of the table or of the rule-change cut make the apply fail and are
retried (§12.6).

**Interop notes — userspace vs kernel differences (both are v0.5.12 behaviour):**

| Aspect | userspace | kernel (nftables + conntrack) |
|---|---|---|
| ICMP from a source with a rule | echo request only | **all** ICMP/ICMPv6 types |
| ICMP errors | accepted only when they quote a packet this node sent to that peer on a live flow | accepted when conntrack calls them `related` (wider; upstream finding #60, open) |
| New TCP without SYN | dropped (also SYN+ACK, SYN+FIN, SYN+RST) | accepted if it matches a rule (conntrack "new"; depends on `nf_conntrack_tcp_loose`) |
| IPv4 fragments | non-first fragments dropped | reassembled by conntrack, accepted |
| IPv6 extension headers | dropped | handled by the kernel |
| Flow timeouts | TCP 15 min unanswered, 24 h established; UDP 2 min; echo 30 s; extended only by this node's packets; FIN → 30 s; RST ends | kernel conntrack defaults (packets in both directions refresh) |
| Packets of existing connections to a non-local address | dropped | accepted (`established,related` precedes the destination check; forwarded replies to connections the host forwarded out, e.g. from containers, pass) |
| New connections to a non-local address / forwarded | dropped | dropped (input: no jump to `allow`; forward: `counter drop`) |
| Host ports published by Docker (DNAT to a container) | reachable if a rule allows the port (the filter sees the mesh address before the host's DNAT; no subspace forward chain) | **not reachable** (DNAT'd packets traverse `forward`, where new connections are dropped) |
| Revocation on rule change | every `SetRules`; revoked flows kept as tombstones that pass nothing either way | when the rules differ or a peer source is new; conntrack entries marked and dropped both ways (deleted if marks are unavailable: then cut only until this node's next packet) |
| Connections across a daemon restart | carried over in `flows.json` for 2 min, re-judged | kept by the kernel's conntrack, re-judged at the first map |
| Flow table limits | 4096 per remote address, 65 536 total, LRU eviction | kernel `nf_conntrack_max` |

docs/spec.md §4 says both implementations enforce identical rules, with the `related`
ICMP difference as the one known exception; v0.5.12 differs as above. The allow/deny decision for a TCP SYN, a UDP datagram or an echo request **to the
mesh address** is identical, as is the revocation outcome for peer-opened TCP/UDP
connections.

## 14. Mesh DNS

### 14.1 Stub resolver (`client/meshdns/meshdns.go`, `core/dns/dns.go`)

The daemon runs a DNS stub on UDP and TCP (2-byte length-prefixed messages, several per
connection, 10 s idle timeout; `client/meshdns/meshdns.go:410-473`). **Changed in v0.5.8
(finding #64):** on each address the stub listens on UDP **and** TCP or on neither; if
either can't be bound the address is not used and no DNS hook is installed for it
(v0.5.0 logged and skipped a TCP listener it couldn't bind). The stub's addresses are
unprivileged, so a local user could otherwise hold the TCP port and answer clients that
retry over TCP. A listener that couldn't be bound is tried again (5 s, doubling to 5 min;
`client/daemon/dns.go:12-23,99-147`). On each applied map with a non-empty `mesh_domain`
it loads `dns` records (names lowercased; several records per name allowed) and the mesh
domain. Behaviour (normative for the split-horizon guarantee):

- Requests must have QR=0 and exactly one question; anything else (or malformed) gets no
  reply. Names are compared lowercased without the trailing dot. Receive buffer 4096 bytes.
  **Since v0.5.11** a name with a label that contains a `.` byte is malformed (no reply):
  joined with dots it would read as more labels than it has, and be classified and answered
  as another name (`core/dns/dns.go:68-119`). A compatible stub MUST NOT treat such a name
  as the dotted name it spells.
- **In the mesh domain** (`qname == mesh_domain` or ends with `.` + mesh_domain): answered
  authoritatively, never forwarded.
  - **Discovery names (new in v0.5.11; extended in v0.5.12).** A name whose first label is
    `wpad` or `isatap` (web proxy and ISATAP router auto-discovery, which systems look up by
    themselves under every search domain) is **NXDOMAIN**, whatever the map holds: neither a
    record of that name (a node enrolled as `wpad` before v0.5.11; new nodes can't take the
    name, 02) nor a service name (`wpad.<node>.<tranche>.<mesh>`) is answered from the mesh.
    **From v0.5.12** neither is a service name *under* such a node: `<svc>.wpad.<tranche>.<mesh>`
    (and likewise under `isatap`) is NXDOMAIN too, instead of resolving to the node as in
    v0.5.11; the node's own records are not answered either way. A compatible client MUST NOT
    answer any of these from the mesh: whoever enrolled such a node would configure the proxy
    or IPv6 router of every node that can see it, and a service name under it is one search
    domain away from the bare name.
  - Exact record match, else (service names) the name with its **first label removed**
    (`grafana.vps.cloud.<mesh>` → `vps.cloud.<mesh>`). Only one label is stripped:
    `a.b.vps.cloud.<mesh>` is NXDOMAIN. **Since v0.5.11** the stripped name counts only if it
    is a node's name: a record in the map of the shape `<node>.<tranche>.<mesh>`, where
    `<tranche>.<mesh>` is a tranche zone and `<node>` is **not** itself the name of a tranche
    the stub knows (self's tranche, the tranches of the map's search domains, and the tranche
    zones of the map's records) (`nodeName`, `client/meshdns/meshdns.go:248-305,511-523`).
    Otherwise a node called `core` in tranche `edge` would answer for `<x>.core.edge.<mesh>`,
    which the search domain `edge.<mesh>` makes of a short `<x>.core`, and an operator
    record directly under the mesh domain such as `files.<mesh>` would answer for `<x>.files.<mesh>`. Until v0.5.10 any record
    did.
  - Found: RCODE 0 with the A answers (qtype A) or AAAA answers (qtype AAAA) among the
    record's addresses; any other qtype, or no address of that family, gives RCODE 0 with
    no answers (NODATA). Peer records are IPv4 only; operator-defined records (§5.1) may
    carry IPv6 addresses.
  - Not found (including the bare mesh domain and tranche zones): **NXDOMAIN** (RCODE 3).
    No SOA in the authority section.
  - TTL **30 s**. Header flags: QR, AA, RA set; RD copied from the query; ID copied; the
    question is echoed; answer names are written uncompressed.
- **Overrides (new in v0.5.1; `client/meshdns/meshdns.go:531-540`).** For a name outside
  the mesh domain, if the map has a record whose name is not under the mesh domain and
  equals the query name **or any enclosing name of it** (nearest first: `a.b.example.com`
  matches records `a.b.example.com`, `b.example.com`, `example.com`, `com`), the stub
  answers from that record and MUST NOT forward the query: RCODE 0 with the record's A
  (qtype A) or AAAA (qtype AAAA) addresses, and RCODE 0 with no answers for every other
  qtype or a family the record has no address for, so nothing falls through to a real
  resolver. Addresses are returned as given, `0.0.0.0` and `::` included. TTL 30 s, flags
  as above.
- **Closed short names (new in v0.5.8):** while the node has failed closed, the names of
  §14.4 are answered NXDOMAIN (TTL 30 s) and not forwarded.
- **Other names** are forwarded byte-for-byte (over UDP when the query came over UDP, over
  TCP when it came over TCP) as described in §14.3; if nothing usable comes back: SERVFAIL
  (RCODE 2, no answers).
- **Outside answers that name mesh names (new in v0.5.11;
  `client/meshdns/meshdns.go:547-594`, `core/dns/dns.go:228-270`).** Before a forwarded reply
  is passed on, the stub reads the owner name of every record in its answer, authority and
  additional sections, and the target of every CNAME and DNAME among them. If any of these
  names is one the stub answers itself — under the mesh domain, or equal to or under the name
  of an override record (§5.1) — or the reply can't be parsed that far, the client gets
  **SERVFAIL** instead (RCODE 2, no answers; counted, logged at debug level). Mesh names come
  only from the map; a record for one from an outside resolver, passed on, could be cached by
  the system's resolver and answer later lookups of that name. A compatible stub MUST NOT pass
  on such a reply.
- A name not in the map (e.g. a node in a more-trusted tranche) MUST be NXDOMAIN; the stub
  MUST NOT forward mesh-domain queries.
- **Bounds (new in v0.5.8):** at most **256** forwarded UDP queries in progress (a query
  beyond that gets no reply; names the stub answers itself need no slot) and **64** open
  TCP connections (further ones are closed at once) (`client/meshdns/meshdns.go:102-106,394-426`).

The stub loads records even when the OS installation below is refused. While failed closed
it keeps the mesh domain with no records, so every mesh name is NXDOMAIN
(`client/daemon/apply.go:494-508`).

### 14.2 OS installation (`client/oshook/oshook.go:211-422`, `client/oshook/darwin_dns.go`, `client/oshook/linux_dns.go`)

**Domain validation (new in v0.3.0).** Before installing, the client MUST validate
`mesh_domain` and every `search_domains` entry as a domain name (they become a file name
under `/etc/resolver`, `resolvectl` arguments and `/etc/resolv.conf` content): 1–253
characters, at least two dot-separated labels, each label either 1–63 characters of
lowercase `a-z`, `0-9` and inner `-`, or one of the reserved labels `www`, `api`, `relay`,
`_acme-challenge`, `_zp`, `hyperspace`, `subspace`, `zeropoint`, `localhost` (matched
case-insensitively) (`client/oshook/oshook.go:305-350`, `core/validate/validate.go:16-21,45-63,84-101`).
**New in v0.4.0:** first, `mesh_domain` and every search domain are lowercased and a
trailing dot is removed (DNS names are case-insensitive); a search domain that is still
invalid is **dropped** (logged once per distinct set: `ignoring invalid search domains from the
coordinator`) and duplicates are removed, keeping the order of first occurrence
(`CleanDomains`, `client/oshook/oshook.go:319-338`; `client/daemon/daemon.go:725-737`).
**Since v0.5.11** the client first moves its own tranche's zone (`<self.tranche>.<mesh_domain>`,
compared without case and trailing dot) to the front of the list, keeping the others in the
map's order (`meshdns.SearchOrder`, `client/meshdns/meshdns.go:303-326`), so a short name
resolves to a node of its own tranche before one of the same name elsewhere, also with a
coordinator before v0.5.11 that sorts the list by name (§5). A compatible client SHOULD do
the same.
**Since v0.5.8** every OS tool is run by its path in `/usr/sbin`, `/usr/bin`, `/sbin` or
`/bin`, never by bare name through `PATH` (`client/oshook/oshook.go:74-93`). The
cleaned values are what the hook installs. If `mesh_domain` is still invalid, **nothing** is
installed for that map (the error is shown in status and retried on the next map).
Coordinator-side name rules (13) only produce valid names, so this matters only against a
misbehaving coordinator. **Interop note:** v0.3.x clients refuse the whole installation if any
search domain is invalid, and refuse an upper-case `mesh_domain`.

Installed after a map is applied, and re-installed only when `mesh_domain`, the
`search_domains` list or the usable fallback resolvers (§14.3) change
(`client/daemon/daemon.go:660-665`, `client/daemon/apply.go:509-522`). **Changed in v0.5.8:**
instead of checking every 2 s, the client re-checks the installation when the hook reports
that a file it depends on was written (resolv.conf; on macOS the resolver file and the
system's network preferences), at 2, 5, 15 and 45 s after the tunnel came up, and every
5 min; if another program overwrote it, it is re-applied. During the first minute after the
tunnel comes up an overwrite is expected (systemd-resolved reacting to the new interface)
and is not counted in status (`client/daemon/dns.go:12-31,53-97,149-181`). The resolved
method always reports intact. Removed when the tunnel goes down. Method by host:

| Host | Stub listens on | Installation |
|---|---|---|
| macOS | `127.0.0.1:53530` | write `/etc/resolver/<mesh_domain>` (mode 0644): `# Managed by subspace. Removed when the tunnel goes down.\nnameserver 127.0.0.1\nport 53530\ntimeout 2\n`. Search domains are **not** installed. Since v0.5.8 the file is created anew (never written through whatever was at that name), and every other regular file in `/etc/resolver` that starts with `# Managed by subspace` (an earlier mesh domain's, or one left by a crashed daemon) is removed at install, at removal and at start; others' files are left alone. |
| Linux, lookups go through systemd-resolved: `resolvectl` is in `PATH` **and** either `/etc/resolv.conf` has a `nameserver 127.0.0.53` or `nameserver 127.0.0.54` line, or a `hosts:` line of `/etc/nsswitch.conf` lists `resolve` before `dns` (scanning `hosts:` lines in order, the first of the two tokens found decides) | `127.0.0.1:53530` | `resolvectl dns <if> 127.0.0.1:53530`; `resolvectl domain <if> ~<mesh_domain> <search…>`; `resolvectl default-route <if> false`. Removal: `resolvectl revert <if>`. |
| Linux otherwise | `127.77.0.53:53` | back up `/etc/resolv.conf` to `<state dir>/resolv.conf.orig` and replace it with a managed file (since v0.5.8 atomically, by a temporary file and rename, where the directory allows it, else in place; if it is a symlink, the file it leads to is replaced; **since v0.5.11** the link is resolved once and that one name is read and replaced: `/etc/resolv.conf`'s own link is followed, a further link only where it sits in a directory that only root may change (owned by root, not group- or world-writable), at most 8 links, and the target must be a regular file of at most 1 MiB; otherwise nothing is written and the error is shown, `client/oshook/files.go:82-185`, `client/oshook/linux_dns.go:133-219`): first line `# Managed by subspace (restored on subspace down; original in <backup>)`, then `nameserver 127.77.0.53`, the original's other lines except comments, `nameserver`, `search` and `domain` lines, then `search <map search domains> <original search/domain entries>`. The original nameservers (port 53) become the stub's upstreams. |

**Change from v0.2.1:** a `/etc/resolv.conf` that is merely a symlink into
`/run/systemd/resolve/` no longer selects the resolved method. In systemd-resolved's
"uplink" mode (Amazon Linux 2023's default) that file lists the upstream servers and glibc
queries them directly, bypassing per-link DNS; v0.5.12 uses the resolv.conf method there,
replacing resolved's file under `/run` (which resolved may regenerate; the check above
re-applies it).

**Interop note:** on macOS short names (`ssh vps`) do not resolve because search domains
are not installed; docs/spec.md §0 says the resolver adds every visible tranche as a search
domain.

**All queries (new in v0.5.0).** When the map has at least one **usable** fallback resolver
(§14.3), the client routes all of the system's DNS to the stub
(`client/daemon/daemon.go:689-723`, hooks at `client/oshook/darwin_dns.go:120-168,343-455`,
`client/oshook/linux_dns.go:56-74`):

| Host | Additional listener | Installation for all queries | The system's own resolvers (§14.3) |
|---|---|---|---|
| macOS | `127.0.0.1:53` (UDP and TCP) | for every enabled network service (`networksetup -listallnetworkservices`, skipping `*` disabled ones): save its DNS servers (`networksetup -getdnsservers`) to `<state dir>/macos-dns.json` (0600; services already saved keep their saved values; a saved `127.0.0.1` counts as none), then `networksetup -setdnsservers <svc> 127.0.0.1` for each service not already pointing there (the saved values are on disk before anything is changed). Removal and crash recovery (**changed in v0.5.8**): for each saved service that **still** points at `127.0.0.1`, put its saved list back (`Empty` for none); a service changed by someone since keeps its newer setting; a service that no longer exists is dropped; a service whose restore fails stays in the file for the next attempt; the file is deleted when none is left. Intact = every **enabled** service points at `127.0.0.1` (so a service added since counts as overwritten), worked out again only when the system's network preferences file or the saved state changed | the primary service's DHCP servers, `State:/Network/Service/<PrimaryService>/DNS` `ServerAddresses` via `scutil` (port 53, loopback skipped), else the servers saved from manual settings; looked up again when the interfaces' addresses or the preferences change (every 10 s for the first minute after a change), else at most every 5 min |
| Linux, systemd-resolved | none | as above, plus routing domain `~.` first and `resolvectl default-route <if> true` | nameservers of `/run/systemd/resolve/resolv.conf` (loopback skipped; link-local keep their zone); read again when the file changes |
| Linux otherwise | none | unchanged (the managed resolv.conf already sends everything to the stub) | the original nameservers, as before |

If the stub can't bind the additional listener on UDP and TCP (another program owns
`127.0.0.1:53`), the client logs it once, installs without all queries (system DNS
untouched) and, since v0.5.8, tries the address again (5 s, doubling to 5 min), taking all
queries once it can. Without a usable fallback resolver an earlier takeover is undone
(macOS restores the saved settings; resolved gets `~.` removed and `default-route false`).

**Crash recovery (v0.5.0; extended in v0.5.8, finding #110).** What an earlier daemon
process left installed is undone (macOS: saved DNS servers restored, own resolver files
removed; resolv.conf method: the backup is put back **only if the file is still the managed
one**, since otherwise another program has written a newer one, and the backup is
forgotten; resolved: nothing, the per-link settings went with the old interface)
(`client/oshook/oshook.go:262-286`, `client/oshook/darwin_dns.go:196-205,393-435`,
`client/oshook/linux_dns.go:192-219`):

- before each new session starts its stub (`client/daemon/wiring.go:218-221`);
- since v0.5.8 also when the daemon process starts, on `subspace down` with the tunnel
  already down, and on `subspace uninstall` after the service is stopped (12).

Without this, a daemon killed while it held the system's DNS would leave it pointing at a
stub that isn't running, and the next process couldn't resolve the coordinator to get a
map.

### 14.3 Where non-mesh names go (v0.5.0; rewritten in v0.5.8; `client/meshdns/meshdns.go:596-905`)

**Usable fallback resolvers (new in v0.5.8, finding #111).** From the map's `dns_upstreams`
the client MUST drop every entry that is invalid, has port 0 or a zone, or whose address
(unmapped) is loopback, unspecified, multicast or inside the mesh ranges (§11): loopback is
the stub itself or anyone on the machine, and a resolver inside the mesh is unreachable
when the node has failed closed, when every lookup on the machine would wait for it.
Duplicates are removed; at most the first **8** are used. Dropped entries are logged once
per distinct list (`client/daemon/daemon.go:667-687,697-702`, `client/meshdns/meshdns.go:222-239`).
If none is left the client behaves as without `dns_upstreams`.

For a query the stub does not answer itself (§14.1), with `F` = the usable fallback
resolvers (only when §14.2's all-queries installation is active) and `O` = the system's own
resolvers:

1. If the name is **local-only**, it goes to `O` only: a single label (no dot), or a name
   in or under `local`, `lan`, `home`, `home.arpa`, `internal`, `localdomain`,
   `localhost`, `corp`, `intranet`, `private`, `10.in-addr.arpa`, `168.192.in-addr.arpa`,
   `254.169.in-addr.arpa`, `d.f.ip6.arpa`, `8.e.f.ip6.arpa`, or `<16–31>.172.in-addr.arpa`
   (`client/meshdns/meshdns.go:640-671`).
2. Otherwise the resolvers of `F` that are not paused (below) are **raced** (v0.5.8; v0.5.0
   asked them one after another with 1.5 s each): the first is asked; the next is asked as
   well as soon as the one before has failed or answered SERVFAIL/REFUSED, or has not
   answered within **250 ms**; all asked stay in the race; the list as a whole has
   **1.5 s** from the first question. The first reply whose RCODE is not SERVFAIL or
   REFUSED ends the race. If it is not NXDOMAIN, it is returned.
3. NXDOMAIN from `F` (a LAN or company-internal name the public resolvers don't know): `O`
   is asked; a NOERROR reply from `O` is returned, else the NXDOMAIN from `F`.
4. Only SERVFAIL/REFUSED from `F`, no reply, or no unpaused resolver in `F`: `O` is raced
   the same way with **3 s** for the list; the first reply that isn't SERVFAIL/REFUSED is
   returned, else a SERVFAIL/REFUSED received from `O`, else one received from `F`, else
   SERVFAIL. If every resolver of `O` is paused, all of them are asked anyway.
5. **Resolvers that don't answer (v0.5.8; replaces the 30 s skip of all of `F`).** A
   resolver that gave no reply in the time it had is paused for **30 s** and probed at
   once by the stub itself (a query for the root's NS records); a resolver that twice in a
   row had not answered 250 ms after being asked when a later one answered is paused too.
   A paused resolver is not asked for clients' queries; when its pause is over it is
   probed again, and it is used again only once a probe (or a query) is answered. A new `F`
   clears all of this.

A reply is accepted from a resolver only if it **answers the query** (v0.5.8, finding #126;
`core/dns/dns.go:157-180`): same ID, QR set, and the same question (name compared without
case, type and class equal); a reply without a question section counts only if its RCODE
is not 0. Anything else arriving on the socket is passed over and the wait goes on (v0.5.0
accepted any datagram of at least 4 bytes with the query's ID). UDP exchanges use a
connected socket. Without `dns_upstreams` only `O` is used (the v0.4.x behaviour).

### 14.4 Short names while failed closed (new in v0.5.8, finding #111; `client/meshdns/meshdns.go:326-373,541-543`)

Where the OS resolver has the mesh's zones as search domains (Linux), a lookup of
`db.core.<mesh>` that gets NXDOMAIN is followed by a lookup of the bare `db`, which the stub
would forward to the system's own resolvers like any single-label name; whoever answers for
the local network could then name an address of their own for it, and what was meant for a
mesh peer would go there in clear. Therefore:

- From each map applied with a valid lease and not quarantined, the client remembers the
  set of **short names**: the first label of every `dns` record whose remainder equals one
  of the map's `search_domains` (case-insensitively, trailing dots ignored).
- While the applied map is a closed form or quarantined (§12.6), the stub MUST answer a
  query for exactly such a single-label name with NXDOMAIN and MUST NOT forward it. At
  session start with an expired stored map the set is taken from that stored map.
- The next live map clears the set (`client/daemon/apply.go:485-507`, `client/daemon/daemon.go:578-583`).

---

## 15. Open questions

1. `revoked_serials` is enforced by v0.5.12 clients only against relay certificates
   (§12.3); whether clients should also check it elsewhere (e.g. service certificates of
   peers they connect to) is not specified upstream.
2. Whether the userspace/kernel filter differences in §13.3 are intended; a new client
   SHOULD follow §13.1 and MAY match either column for the listed edge cases.
3. Expected behaviour when two distinct tranches share a level: v0.5.12 closes the
   ceiling both ways (§2.4); docs/spec.md does not address it.
4. Whether coordinators are meant to guarantee monotonic `issued` across clock
   adjustments (§3, §10); v0.5.12 relies on the wall clock.
5. Whether the coordinator's `mesh_cidr` check is meant to be as strict as the client's
   `mesh_ranges` check (§3, §11); as built, a coordinator can be initialised with a range
   every v0.5.8+ client ignores.

## 16. Docs vs code

- docs/spec.md §3c says a zeropoint node "only learns its route targets". v0.5.12 shows a
  gate node every node with a non-empty grant in either direction; with the default policy
  that is its route targets plus its owner's (service user's) nodes in more trusted
  tranches, which may open connections to it. Since v0.5.8 the latter are reply-only
  entries, bare under §5.2's condition, so the gate node learns their keys and mesh
  addresses but not their names.
- docs/spec.md §10 says reply-only peers "carry only node id, WireGuard key, ML-KEM key or
  its hash, and mesh addresses"; as built that holds only between two nodes that send a
  session token, or with `-withhold-from-old-clients` (§5.2), which the same section says
  further down.
- docs/spec.md §4 says both filter implementations enforce identical rules but for `related` ICMP errors; see §13.3 for the others.
- docs/spec.md §0 promises search domains everywhere; macOS does not install them (§14.2).
- Resolved in v0.4.0's docs/relay.md: clients report `mapped`/`nat` only on the userspace
  datapath (§6.3). On the kernel datapath the relay echoes leave from the PQ socket, whose NAT
  mapping is not WireGuard's, so offering it as a WireGuard candidate would be wrong; kernel nodes
  therefore never get relay-observed mapping candidates (Linux nodes behind NAT default to the
  userspace datapath, 05 §8). Earlier docs/relay.md said kernel nodes report it.
- docs/spec.md §0 says the stub never answers a mesh name whose first label is `wpad` or
  `isatap`, "nor a service name under one". Resolved in v0.5.12: v0.5.11 still resolved a
  service name under an existing node of that name (`<svc>.wpad.<tranche>.<mesh>`); v0.5.12
  answers it NXDOMAIN, as the spec says (§14.1). New nodes can't take these names (02).
- docs/spec.md §10 describes `Peer.caps` and the search-domain order as implemented (§5,
  §5.5, §12.2).
- `tranche.routable` does not enter map computation; it is enforced only when a route is
  created (`server/db/db.go:926-927,992-994`).
