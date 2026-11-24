<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 04 — Network maps, policy and enforcement

Release: **v0.5.6** (snapshot commit 8f16cec). Copyright (c) 2026, Mirae Research.

This document specifies:

- **Part A (coordinator):** the policy model and the exact algorithm by which the
  coordinator builds each node's `NetMap` — peer visibility, the downhill flow rule,
  pinholes and routes, owner scope, node restriction, `may_open`, `ports`, inbound rules
  (including the SSH port mapping), DNS records and search domains, endpoint candidates
  (including relay-observed mappings), revoked serials, quarantine, relays and tickets.
- **Part B (wire):** the `NetMap` JSON schema.
- **Part C (client):** exactly how a client applies a map — which maps it accepts, which
  WireGuard peers it configures, endpoint choice, the inbound packet filter (stateful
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
state of every node (`server/coord/coord.go:62-91,301-320,418-426`):

| Input | Content (store tables; see 13 for full schemas) |
|---|---|
| Tranches | `id, name, level (0–1000, 0 = most trusted), exposed, routable, gate, relay, subnet4, subnet6, last_ip4` |
| Users | `id, username, status (active \| suspended)` |
| Nodes | `id, owner_user_id, tranche_id, name, mesh_ip4, mesh_ip6, wg_pubkey, mlkem_static_pubkey, node_cert_serial, node_cert_not_after, service_certs[], revoked_certs[], restrict_scope, key_expires_at, status (active \| disabled \| quarantined)` |
| Groups | `id, name, members[] (user ids)` |
| Policy | one row: `rules[]` (§2) |
| Pinholes | `from_node_id \| from_tranche_id, to_node_id, ports[], expires_at` |
| Routes | `gate_node_id \| gate_tranche_id, target_node_id, target_port, status (active \| disabled), review_at` |
| Relays | `node_id, priority, endpoints[], serves[], status` |
| Live state | per node, from its last sync (03 §5.3): `endpoints, public, wg_port, pq_port, ssh_port, observed, mapped, nat, client_version` |
| Now | coordinator clock, UTC |

`service_certs[]` and `revoked_certs[]` are lists of `{serial (hex), not_after}`
(`core/model/model.go:347-354,373-406`); they feed `revoked_serials` only (§4).

`mesh_ip6` and `subnet6` are still never assigned by v0.5.6 (no code path sets them except
clearing `mesh_ip6` on tranche moves, `server/hostctl/commands.go:330`); every IPv6 field
below is therefore absent in practice but MUST be handled as specified if present.

*(Informative.)* Since v0.3.0 the coordinator hands out a tranche's IPv4 addresses round
robin from the last one handed out (`last_ip4`; on older tranches from the highest address
in use), so a deleted node's address — for which peers may still hold flows or rules — is not
reused until the subnet wraps (`server/coord/coord.go:327-370`). v0.2.1 reused the lowest
free address.

## 2. Policy model

### 2.1 Definitions (`core/policy/policy.go:137-146,176-181`)

- **Active(n)** ⇔ `n.status == "active"` ∧ `now < n.key_expires_at` ∧ the owner user exists
  ∧ `owner.status == "active"`. (Quarantined, disabled, owner-suspended, owner-missing and
  key-expired nodes are all *not active*.)
- **IsRelay(n)** ⇔ n's tranche exists and has `relay = true`. Relays are never mesh peers:
  no flow, pinhole or route involves them.

### 2.2 Rules (`core/policy/policy.go:29-107`)

Stored form (JSON, field names exact):

| JSON | Type | Meaning |
|---|---|---|
| `from` | string | subject: `"*"`, `"user:<user id>"`, `"group:<group id>"` |
| `to` | string | target: `"*"`, `"self"`, `"user:<id>"`, `"group:<id>"`, `"node:<id>"`, `"tranche:<id>"` |
| `ports` | []PortRange | non-empty; each `{proto: "tcp"\|"udp", from ≥ 1, to ≥ from}` |
| `ssh_as` | []string, omitempty | SSH principals (09) |
| `require_touch` | bool, omitempty | SSH touch requirement (09) |
| `ssh_forwarding` | bool, omitempty | **new in v0.3.0:** SSH certificates for this rule's `ssh_as` principals carry agent, X11 and port forwarding (09). Validation rejects `ssh_forwarding: true` without `ssh_as` (`core/policy/policy.go:72-74`). |

`ssh_forwarding` affects SSH certificate issuance only; it never enters map computation.

The default policy (created at init) is one rule: `{"from":"*","to":"self","ports":[{"proto":"tcp","from":1,"to":65535},{"proto":"udp","from":1,"to":65535}]}`
— every user reaches all of their own nodes on all ports (`core/policy/policy.go:52-58`).
Admins edit a *named* form (`user:alice`, `tcp/22`, `udp/53-54`, `tcp/*`, `*`, plus the
same `ssh_as`, `require_touch`, `ssh_forwarding` fields) that the coordinator resolves to ids
(`server/coord/policynames.go`; see 13). Rules are evaluated as a set: order does not matter,
grants are unioned.

**Subject match** `subjectMatches(ref, userID)` (`core/policy/policy.go:192-202`):
`"*"` → true; `"user:X"` → `X == userID`; `"group:G"` → the first group in the group list
with id `G` contains `userID`; anything else → false.

**Target match** `targetMatches(ref, src, dst)` (`core/policy/policy.go:204-220`):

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

Vectors (`core/policy/policy_test.go:172-188`): `{tcp 10, tcp 11, tcp 5-9, udp 53}` →
`[tcp 5-11, udp 53-53]`; that ∩ `{tcp 8-100}` → `[tcp 8-11]`.

### 2.4 Tranche ceiling (`core/policy/policy.go:222-238`)

`ceilingOpen(src, dst)`, with `S` = src's tranche, `D` = dst's tranche:

1. S or D missing → closed.
2. `S == D` and `S.gate` → closed (gate nodes never talk to each other).
3. `S == D` → open.
4. `S.level < D.level` → open (more trusted may open to less trusted).
5. otherwise → closed. This includes **two different tranches with equal level**, in both
   directions.

### 2.5 Exceptions (`core/policy/policy.go:240-261`)

For a pair (src, dst):

- **pinhole ports** = ∪ `p.ports` over pinholes with `p.to_node_id == dst.id` ∧
  `now < p.expires_at` ∧ (`p.from_node_id == src.id` ∨
  (`p.from_tranche_id ≠ ""` ∧ `p.from_tranche_id == src.tranche_id`)).
- **route ports** = ∪ `{tcp r.target_port}` over routes with `r.target_node_id == dst.id` ∧
  `r.status == "active"` ∧ `now < r.review_at` ∧ (`r.gate_node_id == src.id` ∨
  (`r.gate_tranche_id ≠ ""` ∧ `r.gate_tranche_id == src.tranche_id`)). Routes are always
  TCP.

`now` is the time the map is built. A pinhole's `expires_at`, a route's `review_at` and a
node's `key_expires_at` (§2.1) therefore change grants without any commit. **New in
v0.5.6:** the coordinator raises the map version at each such instant, so the nodes
concerned get a map built after it (03 §5.5); up to v0.5.5 they kept their last map until
something else changed the version.

### 2.6 Owner scope and restriction

- **ownerScope(src, dst)** = ∪ `rule.ports` over rules with
  `subjectMatches(rule.from, src.owner)` ∧ `targetMatches(rule.to, src, dst)`
  (`core/policy/policy.go:263-272`).
- **restricted(src, dst)** ⇔ `src.restrict_scope ≠ ""` ∧ no comma-separated, whitespace-trimmed
  element `t` of it satisfies `targetMatches(t, src, dst)` (`core/policy/policy.go:274-284`).
  It can only narrow.

### 2.7 Grants — the single source of truth

`Grants(src, dst)` = the set of ports src may **open new connections** to on dst
(`core/policy/policy.go:286-298`):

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

`Check(src, dst, proto, port)` (`core/policy/policy.go:300-334`) is the explanatory
single-port form used by `hyperspace policy test` (informative): it returns the first
failing step of `inactive → relay → ceiling → owner-scope → restriction`, else
`allowed`. Its allow/deny result equals `Grants(src,dst).Contains(proto, port)`.

### 2.8 SSH port mapping (`server/coord/netmap.go:300-309`)

SSH is authorized as `tcp/22` wherever the target's managed sshd actually listens. With
`port` = the target node's live `ssh_port`:

```
withSSHPort(g, port) = g                       if port == 0 or port == 22 or !g.Contains(tcp, 22)
                     = g ∪ {tcp port..port}     otherwise
```

It is applied after `Grants`, to both directions of every pair (§5 step 2). If the target
has not synced since the coordinator started, its `ssh_port` is unknown (0) and no
mapping happens.

## 3. Map header and `self` (`server/coord/netmap.go:37-66`)

For the requesting node `self` at version `V` (03 §5.5):

1. If `self` does not exist → error (sync answers 500). If self's tranche is the relay
   tranche → error ("relays are not mesh peers…"; sync already answered 403 before).
2. `version = V`; `issued = now` (UTC); `lease_expires = now + 24 h`
   (`api.NetMapLeaseValid`, `core/api/api.go:47`); `mesh_domain = mesh_domain`.
3. `self = {node_id, name, fqdn = <name>.<tranche name>.<mesh_domain>, tranche = tranche
   name, tranche_level, exposed, owner = owner's username, mesh_ip4, mesh_ip6, prefix4 =
   tranche subnet4, key_expires_at, public_addr = self's live public address (absent if no
   live state)}`.
4. `peers = []`, `inbound = []`, `dns = [{name: self.fqdn, addr: self.mesh_ip4}]`,
   `search_domains = []` (always arrays, never `null`). Zone set
   `Z = {<self tranche>.<mesh_domain>}`.

**`issued` monotonicity.** v0.5.6 clients ignore a map whose `issued` is earlier than the
map they currently hold (§10). A coordinator MUST therefore never issue a node a map with an
`issued` earlier than one it issued that node before; v0.5.6 uses the wall clock (`now`), so
the coordinator's clock MUST NOT step backwards (see the interop note in §10).

## 4. Revoked serials and quarantine (`server/coord/netmap.go:68-73,303-330`)

1. `revoked_serials` = the sorted (ascending, as strings), de-duplicated union of:
   - for **every node in the store that is not Active** (including relays, and including
     `self` if self is not active): its `node_cert_serial` if non-empty (regardless of its
     expiry), and the serial of each entry of its `service_certs` with `now < not_after`;
   - for **every node** (active or not): the serial of each entry of its `revoked_certs`
     with `now < not_after`. These are certificates retired before expiry because the node's
     owner or tranche changed (`node transfer`, `node demote`, or a renewal into a new
     identity; `core/model/model.go:392-406`, `server/coord/nodeapi.go:332-342`).

   Omitted when empty. Serials are lowercase hex without leading zeros (Go
   `big.Int.Text(16)` of the certificate serial). The same list is sent to relays
   (`RelaySyncResponse.revoked_serials`, 08) and zeropoint (`GateConfig.revoked_serials`, 11)
   (`server/coord/gate.go:73`, `server/coord/relay.go:177`).
2. If **self is not Active** (quarantined, disabled, owner suspended, keys expired):
   set `quarantined = true` and return the map now: no peers, no inbound rules, DNS with
   only the self record, empty search domains, no relays, no tickets.

v0.2.1 listed only the `node_cert_serial` of inactive nodes. Service certificates were not
recorded by the coordinator before v0.3.0, so certificates issued by a v0.2.x coordinator
are never listed.

## 5. Peers, inbound rules and DNS (`server/coord/netmap.go:75-125`)

Iterate over all nodes **sorted by node id** (byte-wise string order), skipping self and
relay-tranche nodes. For each `other`:

1. `out = Grants(self, other)`, `in = Grants(other, self)`.
2. `out = withSSHPort(out, other.ssh_port)`, `in = withSSHPort(in, self.ssh_port)`
   (live ssh ports; 0 if unknown).
3. If `out` and `in` are both empty: **skip** — the node is invisible (no key, address,
   name or endpoint is disclosed).
4. Append a peer:

   | Field | Value |
   |---|---|
   | `node_id`, `name` | other's |
   | `fqdn` | `<other name>.<other tranche name>.<mesh_domain>` |
   | `tranche` | other's tranche name |
   | `wg_pubkey`, `mlkem_static_pubkey` | other's keys (32 bytes; 1184 bytes ML-KEM-768 encapsulation key) |
   | `mesh_ip4`, `mesh_ip6` | other's addresses |
   | `may_open` | `!out.Empty()` |
   | `ports` | `out.Ranges()` (absent when `may_open` is false) |
   | `endpoints` | `candidates(other)` (§6), only if other has live state |
   | `pq_port`, `ssh_port`, `client_version` | other's live values, only if it has live state (else 0 / absent / absent) |

   `client_version` is what the peer reported on its last sync after sanitizing: since
   v0.3.0 a value that is not 1–64 characters of (case-insensitively) `a-z 0-9 . - + _` is
   stored as empty and therefore omitted (`server/coord/enroll.go:108-115`,
   `server/coord/nodeapi.go:192`).

   A peer with `may_open = false` is a **reply-only** peer: it is configured so that
   replies to connections *it* opens can flow, but self may not open anything to it.
5. If `in` is non-empty, append an inbound rule
   `{peer: other.id, sources: [other.mesh_ip4/32] (+ [other.mesh_ip6/128] if valid), ports: in.Ranges()}`.
6. If `may_open`: append the DNS record `{name: peer.fqdn, addr: other.mesh_ip4}` and add
   `<other tranche>.<mesh_domain>` to `Z`. Reply-only peers get **no** DNS record (a node
   cannot resolve names it may not reach). Peer records are IPv4 only.

Then the operator-defined records (§5.1) are appended, and `search_domains` = `Z` sorted
ascending.

### 5.1 Operator-defined records (new in v0.5.0; `server/coord/netmap.go:126-128,380-452`)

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
addresses). It never adds `mesh_domain` to `Z` (`server/coord/netmap.go:447`). Since v0.5.1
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

## 6. Endpoint candidates

Limits (`server/coord/netmap.go:22-29`): reported endpoints per node **16**; observed
addresses per peer **8**, of which at most **2** from any one observer; candidates per peer
**24**; observations accepted per sync **64**; relay-observed mappings per node **8**
(`server/coord/nodeapi.go:217-221`).

### 6.1 Live-state inputs (`server/coord/nodeapi.go:192-224`)

From the peer's own sync (03 §5.3), each list deduplicated and, except `observed` since
v0.5.2, kept in the node's order:

- `endpoints`: IPv4-mapped addresses unmapped, then kept only if *usable* — valid, port ≠ 0,
  not unspecified, multicast, loopback or link-local (`usableAddr`,
  `server/coord/nodeapi.go:277-282`); at most 16. (v0.2.1 kept any valid address,
  including loopback, link-local and port 0.)
- `observed`: `{peer, addr}` pairs with `addr` unmapped and usable, `peer` non-empty and not
  the reporting node; at most 64 (the first 64 in the node's order). **New in v0.5.2:** stored
  sorted by `peer`, then address and port (`server/coord/nodeapi.go:211-216`), so reporting
  the same observations in another order changes nothing: no new map version (03 §5.3) and
  the same candidates (§6.2).
- `mapped`: usable addresses (not unmapped); at most 8. `nat` ∈ {`""`, `"none"`,
  `"endpoint-independent"`, `"symmetric"`, `"unknown"`}, anything else stored as `""`.
- `public`: the source address of the sync request (unmapped), and `wg_port`.

A change of a node's **effective** mapped candidates (§6.3 step 3) bumps the map version like
any other live-state change (`server/coord/coord.go:374-401`); `mapped`/`nat` changes that
don't alter them do not. Since v0.5.6 a change bumps the version only for an active node and
within the limit on a node's changes; beyond it the change is held until a later sync of
that node, and the candidates of this section are built from the state stored before it
(03 §5.3 step 5).

### 6.2 Observed index (`server/coord/netmap.go:177-251`)

Built once per map from all nodes' live state. Since v0.3.0 each observer contributes at
most 2 addresses per peer and the 8 slots are filled **round robin across observers**, so
one node cannot fill a peer's slots with addresses of its choosing; since v0.5.6 an
observation counts only at an address the observed node is already known at:

```
per := {}                                  # peer id -> one address list per observer, in observer order
for observer o in live-state node ids, sorted ascending:
    skip unless o exists in the store, Active(o), !IsRelay(o)
    mine := {}                             # peer id -> []AddrPort (≤ 2)
    for ob in o.observed (in stored order: sorted by peer, then address and port, since v0.5.2;
                          before, in o's reported order):
        p := node ob.peer; skip if p doesn't exist or p == o
        skip if ob.addr already in mine[p] or len(mine[p]) >= 2
        skip if Grants(o, p) and Grants(p, o) are both empty   # can't plant candidates for strangers
        skip unless knownAt(p, ob.addr)                        # new in v0.5.6, below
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

**Known addresses (new in v0.5.6;** `knownAt`, `server/coord/netmap.go:207-213,235-251`**).**
`knownAt(p, addr)` holds when the IP address of `addr` (the port is not compared, and an
IPv4-mapped IPv6 address compares as the IPv4 address) is one of:

- the address of an entry of `p`'s stored `endpoints`;
- the address of an entry of `p`'s stored `mapped`, whatever `p`'s `nat` says;
- `p`'s `public` address, the one its last sync came from.

All three come from `p`'s own live state (§6.1). A node that has not synced since the
coordinator started has none and is known nowhere, so nothing observed about it counts until
it has. An observer therefore adds a **port** to a host the node itself vouches for (the
mapping a NAT gave it toward that observer), never a host. A coordinator MUST NOT hand out
an observed address that fails this test (it MAY be stricter). Up to v0.5.5 every usable
address a permitted observer reported was taken, so a node with a grant to or from `p` could
have `p`'s other peers send their WireGuard handshakes and punch probes to an address of
its choosing (upstream commit ad86eaa).

**Interop note:** the report (03 §5.1) is unchanged and clients need no change; a client of
any version may keep reporting whatever its WireGuard sees. What changes is which reports
have an effect: an observation of a node at an address its own syncs and reports do not
name (a node whose WireGuard traffic leaves from another address than its coordinator
connection and that reports no mapping there) is no longer offered to anyone.

### 6.3 Candidate list (`server/coord/netmap.go:253-279`, `server/coord/coord.go:82-91`)

```
candidates(other) = dedupe, skip invalid, cap 24, in this order:
    1. other's reported endpoints, in its order
    2. idx[other] (addresses where permitted peers observed it, §6.2)
    3. other.mapped, in its order — only if other.nat == "endpoint-independent"   (new in v0.3.0)
    4. other.public : other.wg_port      (only if public is valid and wg_port != 0)
```

Entries are not sorted and not filtered further (a reported endpoint may be private or
IPv6). The coordinator MUST NOT reorder: the order is the peer's preference. Step 3 is the
address relays observed for the node's own UDP socket (07): behind an endpoint-independent
NAT that mapping is the same for every destination but need not keep the WireGuard port, so
step 4's guess can miss it; behind a symmetric NAT mappings are per destination and are not
offered. The public address in step 4 is correct behind 1:1 NAT (e.g. cloud elastic IPs) and
lets peers detect "same NAT" (§12.4).

**Interop note:** v0.5.6 clients report `mapped`/`nat` only when they run the userspace
datapath (they discover the mapping from their WireGuard socket; `client/daemon/daemon.go:383-385`).
Kernel-datapath nodes never get step-3 candidates. A v0.2.x coordinator ignores `mapped`
entirely (no step 3) and uses the v0.2.1 first-come observed index.

## 7. Relays and tickets

### 7.1 Relays (`server/coord/netmap.go:150-175`)

`relays` = every relay record with `status == "active"` whose node exists and is Active,
and whose `serves` is empty or contains self's tranche id, as
`{name: relay node name, node_id, identity: <name>.relay.<mesh_domain>, priority, endpoints: [{transport, host, port}]}`,
sorted by `priority` ascending, then `name`. Omitted when empty.
**Interop note:** a relay with no endpoints would be emitted with `"endpoints": null`; this is
unreachable in v0.5.6 because the store refuses an `active` relay without endpoints (08 §3.1),
but clients MUST tolerate it.

### 7.2 Tickets (`server/coord/netmap.go:134-147`)

`tickets` = `SignedTickets` over
`{src_node: self.id, src_key: self.wg_pubkey, dsts: [peer.wg_pubkey for every peer in
peers, reply-only included, in peer order] (always an array), issued: now, expires:
lease_expires}`, signed with the coordinator's ticket key (07 for format and use). Omitted
if the coordinator has no ticket key (stores that predate relays and have not run the
relay migration).

`revoked_serials` is used by v0.5.6 clients only to refuse relay TLS certificates (§12.3);
peers are authenticated by their WireGuard keys, not certificates, so the list does not
affect peer configuration. (No v0.2.x client uses the list.)

### 7.3 Quarantined maps

Summarized from §4: `quarantined: true`, `peers: []`, `inbound: []`,
`dns: [self record]`, `search_domains: []`, no `relays`, no `tickets`; `self` (including
`public_addr`) and `revoked_serials` are filled normally.

### 7.4 Peers without live state

After a coordinator restart, a peer that has not yet synced appears (if visible) with no
`endpoints`, `pq_port: 0`, no `ssh_port`, no `client_version`. Its own sync then changes
the live state and every node receives an updated map (03 §5.4).

---

# Part B — Wire schema

## 8. `NetMap` JSON (`core/api/api.go:166-356`)

The decoded `payload` of a `SignedNetMap` (03 §5.6). The schema is unchanged from v0.2.1;
only the content of `endpoints` (§6.3) and `revoked_serials` (§4) changed.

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
| `dns` | []`DNSRecord` | always (array) | names this node may resolve; since v0.5.1 also names outside `mesh_domain` that the node answers itself (overrides, §5.1, §14.1) |
| `search_domains` | []string | always (array) | tranche zones this node can see (plus `mesh_domain` when it receives a record directly under it, §5.1) |
| `dns_upstreams` | []string | omitempty | **new in v0.5.0**: `"ip:port"` resolvers for non-mesh names, in order, before the node's own (§14.3); absent: the node keeps its own resolvers. Sent to every node, quarantined ones included |
| `revoked_serials` | []string | omitempty | lowercase hex serials (§4) |
| `quarantined` | bool | omitempty | node may only talk to the coordinator |
| `relays` | []`Relay` | omitempty | |
| `tickets` | `SignedTickets` | omitempty | `{payload: base64, sig: base64}` (07) |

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
| `mlkem_static_pubkey` | bytes (base64) | always | ML-KEM-768 encapsulation key (1184 bytes) |
| `mesh_ip4` | Addr | always | |
| `mesh_ip6` | Addr | omitzero | |
| `endpoints` | []AddrPort | omitempty | candidates, preference order (§6.3) |
| `pq_port` | uint16 | always | peer's PQ port; 0 = unknown |
| `ssh_port` | uint16 | omitempty | peer's managed sshd port |
| `client_version` | string | omitempty | peer's last reported release (sanitized, §5) |
| `may_open` | bool | always | self may open connections to this peer |
| `ports` | []PortRange | omitempty | ports self may open (informational; the peer enforces) |

### 8.4 `InboundRule`, `DNSRecord`, `Relay`, `RelayEndpoint`, `PortRange`

| Type | JSON fields |
|---|---|
| `InboundRule` | `peer` (node id, diagnostics only), `sources` ([]Prefix, always), `ports` ([]PortRange, always) |
| `DNSRecord` | `name` (FQDN, no trailing dot; under `mesh_domain`, or since v0.5.1 any other name for an override), `addr` (Addr; since v0.5.1 `0.0.0.0` or `::` is possible on an operator-defined record) |
| `Relay` | `name`, `node_id`, `identity`, `priority` (uint32), `endpoints` ([]RelayEndpoint, no omitempty → `null` if nil) |
| `RelayEndpoint` | `transport` (`"udp"` \| `"tls"`), `host` (name under `relay_domain` or IP literal), `port` (uint16) |
| `PortRange` | `proto` (`"tcp"` \| `"udp"`), `from`, `to` (inclusive, uint16) (`core/model/model.go:446-450`) |

### 8.5 Example (node `vps` in tranche `cloud`, default policy)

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
      "node_id": "a1x9…mac", "name": "mac", "fqdn": "mac.core.mesh.example.net", "tranche": "core",
      "wg_pubkey": "AAAA…AAA=", "mlkem_static_pubkey": "…",
      "mesh_ip4": "10.96.0.1",
      "endpoints": ["192.168.1.10:41820", "198.51.100.20:62011", "198.51.100.20:41820"],
      "pq_port": 41821, "client_version": "v0.5.6",
      "may_open": false
    },
    {
      "node_id": "c4m0…web", "name": "web", "fqdn": "web.edge.mesh.example.net", "tranche": "edge",
      "wg_pubkey": "…", "mlkem_static_pubkey": "…",
      "mesh_ip4": "10.98.0.1", "pq_port": 41821, "ssh_port": 41822,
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
  "tickets": {"payload": "…", "sig": "…"}
}
```

(`mac` here is a userspace-datapath node behind an endpoint-independent NAT that reported
`mapped: ["198.51.100.20:62011"]`.)

Quarantined example (compact):

```json
{"version":4190,"issued":"2026-11-20T04:00:00Z","lease_expires":"2026-11-21T04:00:00Z","mesh_domain":"mesh.example.net","self":{"node_id":"b7q2…vps","name":"vps","fqdn":"vps.cloud.mesh.example.net","tranche":"cloud","tranche_level":1,"exposed":false,"owner":"alice","mesh_ip4":"10.97.0.1","prefix4":"10.97.0.0/16","key_expires_at":"2027-05-19T03:04:05.123456Z","public_addr":"203.0.113.7"},"peers":[],"inbound":[],"dns":[{"name":"vps.cloud.mesh.example.net","addr":"10.97.0.1"}],"search_domains":[],"revoked_serials":["3f9a…"],"quarantined":true}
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

Search domains: mac → `cloud.…, core.…, edge.…`; vps → `cloud.…, edge.…`; web → `edge.…`.
Policy-test vectors (`Check(src,dst,"tcp",443)`): mac→vps allowed; mac→web allowed;
vps→mac `ceiling`; web→vps `ceiling`; web→web2 allowed; zp→zp2 `ceiling`; zp→web
`ceiling`; vps→bobvps `owner-scope` (`core/policy/policy_test.go:47-69`).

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
`server/coord/limits_test.go:404-450`); up to v0.5.5 it came with the next unrelated change.

### 9.3 Route `gate tranche → web tcp/8080`, active, review in 1 h

`Grants(zp, web)` = (∅ ∪ route) ∩ (∅ ∪ route) = `[tcp 8080-8080]`, although no rule grants
svc anything on alice's node. zp's map: peer web, `may_open: true`, `ports: [tcp 8080]`,
DNS record `web.edge.…`, search domains `edge.…, gate.…`; no inbound rule. web's map:
peers zp and zp2 as reply-only (`may_open: false`, no DNS) with inbound rules
`[tcp 8080-8080]` from each; zp→web tcp/8081 denied. A disabled route grants nothing
(`core/policy/policy_test.go:92-109`).

### 9.4 Group rule `group:ops → user:bob [tcp 22, tcp 8000-8100]`

`Grants(vps, bobvps)` = `[tcp 22-22, tcp 8000-8100]` (two ranges, tcp/8101 denied).
`Grants(bobvps, vps)` = ∅ (no rule targets alice's nodes for bob), so bobvps sees vps as
reply-only with an inbound rule for those ports (`core/policy/policy_test.go:111-121`).

### 9.5 Inactivity and restriction

- vps quarantined: every pair involving vps is ∅; vps disappears from all maps, its node
  certificate serial (and its unexpired service certificate serials) appear in everyone's
  `revoked_serials`, and vps's own map is the quarantined form
  (`server/coord/relay_test.go:407-425`, `server/coord/limits_test.go:103-126`).
- mac's `key_expires_at == now`: mac is not active (strict `now < key_expires_at`).
- mac `restrict_scope = "tranche:edge"`: mac→vps ∅ (step `restriction`), so vps is no
  longer in mac's map at all (vps→mac is ∅ by ceiling); mac→web still all.
- alice suspended: all of alice's nodes are inactive
  (`core/policy/policy_test.go:123-146`).
- `node demote web cloud` (web moves edge → cloud): web's old node certificate and its
  service certificates move to `revoked_certs` and stay in every map's `revoked_serials`
  until they expire, although web itself stays active (`server/hostctl/commands.go:308-333`).

### 9.6 Managed SSH port (`server/coord/coord_test.go:538-597`)

Policy: `user:alice → tranche:cloud [tcp 22] ssh_as [alice]` and
`user:alice → tranche:edge [tcp 443]`. vps and web report `ssh_port: 41822`.
mac's map: vps `ports = [tcp 22-22, tcp 41822-41822]`, `ssh_port: 41822`; web
`ports = [tcp 443-443]` (no 22, so no 41822). vps's map (after vps reports 41822): inbound
rule from mac includes `tcp 41822`. An `ssh_port` of 0 or 22 adds nothing.

### 9.7 Endpoint candidates (`server/coord/relay_test.go:346-403`)

vps reports `endpoints: ["192.168.1.20:41820", "127.0.0.1:9", "[fe80::1]:41820"]`,
`wg_port: 41820`, `nat: "endpoint-independent"`, `mapped: ["203.0.113.7:62000"]`, and its sync
arrives from `203.0.113.7`; mac (active, may open to vps) reports `observed: [{peer: vps,
addr: "203.0.113.7:61001"}]`. The loopback and link-local endpoints are discarded at sync
(§6.1). Peers then receive vps with
`endpoints: ["192.168.1.20:41820", "203.0.113.7:61001", "203.0.113.7:62000", "203.0.113.7:41820"]`.
With `nat: "symmetric"` (or a kernel-datapath vps, which reports no `mapped`) the
`203.0.113.7:62000` entry is absent. An observation of vps by bobvps (which has no grant
either way with vps) is ignored. So is, since v0.5.6, an observation by mac of vps at
`198.51.100.66:41820`: vps is known at `192.168.1.20` (reported) and `203.0.113.7`
(mapped, and where its syncs come from), not at `198.51.100.66` (§6.2). If ten permitted observers each report three addresses for
vps, idx takes the first address of each observer in observer-id order, then second
addresses, until 8 are taken; no observer's third address is ever used.

---

# Part C — Client

## 10. Accepting a map

Verification and persistence are in 03 §5.6 and §6.2. A client applies every verified map
in full (no diffing at the protocol level), except that **a v0.5.6 client MUST NOT apply a
verified map whose `issued` is earlier than the `issued` of the map it currently holds**,
except after a corrected forward clock jump (below)
(new in v0.3.0, finding #10): a correctly signed but older map replayed within its lease
could otherwise undo a quarantine, a revocation or a narrowed rule. Such a map is ignored
(neither applied nor persisted) and reported as an error ("received a network map issued …,
older than the current one …"); a map with an equal `issued` is accepted. `version` is not
compared (`client/daemon/daemon.go:406-412`, `newerMap` at `client/daemon/daemon.go:523-535`).
**New in v0.4.0:** if the held map's `issued` is more than 5 minutes ahead of the client's
clock, a map whose `issued` is within 5 minutes of the client's clock replaces it (a replay
can't be fresher than its original). Lease handling is in 03 §6.3.

"The map it currently holds" is, in order: the last map applied in this session; at
session start, the persisted map if its lease is still valid (otherwise none, so any map is
accepted). Two internal transitions replace it with a map whose `issued` is the zero time,
after which any map is accepted again: lease expiry (the 30 s maintenance tick applies an
empty map, `client/daemon/daemon.go:803-809`) and a 401 from sync (`client/daemon/daemon.go:455-458`).

**Interop note (coordinator clock):** if the coordinator's clock steps backwards, v0.5.6
nodes ignore every new map until the coordinator's `issued` passes the held one, or until
the held map's lease expires (then the empty map resets the comparison). Each ignored map is
followed by a new sync after the error backoff (1 s doubling to 60 s, 03 §6.1); v0.3.x clients
re-synced at once, in a tight loop. v0.2.x clients have no such check.

## 11. Mesh address

If `self.mesh_ip4` is valid and differs from the current interface address, the client
sets it on the mesh interface (as a /32 host address; 05) and makes it the inbound filter's
only local address (§13.1 rule 1) (`client/daemon/daemon.go:550-556`). The previous address
is not removed from the interface, but connections to it are cut (§13.1 rule 7).

## 12. Peers (`client/daemon/daemon.go:557-637`)

### 12.1 Which peers

If `now < lease_expires` and `quarantined` is false, **every** entry in `peers` (reply-only
peers included) MUST be configured as a WireGuard peer; otherwise **no** peer is
configured and relays are released. Peers not in the map MUST be removed (and their PSKs
forgotten). A client MUST NOT configure WireGuard peers that are not in the map.

Per peer:

- `AllowedIPs` = `[mesh_ip4/32]` plus `[mesh_ip6/128]` if present. Nothing else (no subnet
  routes, no exit nodes). The client routes exactly these prefixes to the mesh interface
  (05).
- Preshared key: the current PQ-derived PSK if one exists, else a fresh **random**
  placeholder (never all-zero) until the PQ exchange completes (06).
- Persistent keepalive: 25 s if none of this host's (first 8) local addresses is a public
  global unicast address ("behind NAT"), else off (`client/daemon/daemon.go:562-567,690-718`).
- `may_open` and `ports` do **not** change the WireGuard configuration; they are shown in
  status only. Direction is enforced by the *peer's* inbound filter.

### 12.2 PQ peers

Each peer is also handed to the PQ exchange with its ML-KEM key and an endpoint list: the
relay virtual PQ address first, then `(addr of each candidate, pq_port)` if `pq_port ≠ 0`.
One thing about the exchange is chosen from the peer's `client_version`: whether its Inits
are authenticated (`pqAuthInit`, `client/daemon/daemon.go:589,639-652`; exact rule and
interop notes in 06 §7.2). Inits are sent unauthenticated (and accepted unauthenticated)
only if `client_version` parses as `vX.Y.Z` and is below `v0.3.0`. Every other value gets
authenticated Inits (06): a release at least `v0.3.0`, empty (unknown), `dev`, and any other
string that is not `vX.Y.Z`; that has been the rule since v0.5.4 (v0.3.0 – v0.5.3 sent
unauthenticated Inits to every value that was neither `dev` nor a release at least
`v0.3.0`). **Changed in v0.5.5:** `client_version` no longer selects an exchange. Up to
v0.5.4 a peer shown on a release below `v0.2.0` got the v1 exchange (v0.2.1 – v0.5.3 also
gave it to every value that was neither `dev` nor a release at least `v0.2.0`); since v0.5.5
there is only one exchange, and such a peer is offered that one, with unauthenticated Inits, which a
client of that age cannot answer (06 §10.2). A client MUST NOT speak v1 with any peer,
whatever the map says (06 §3.5).

### 12.3 Relays and tickets

With a valid, non-quarantined map, `relays` and `tickets` are passed to the relay manager
(07); otherwise it is given none (`client/daemon/daemon.go:602-606`). **New in v0.3.0:** when
connecting to a relay over TLS, after the normal chain and name checks, the client MUST
refuse the relay's certificate if its serial (lowercase hex) is in the current map's
`revoked_serials` (`client/daemon/daemon.go:1293-1300`, `client/relaynet/relaynet.go:324-334`).
Relay deliveries whose source key is not a current peer are dropped (07).

### 12.4 Endpoint choice (`client/daemon/daemon.go:654-686`)

For each peer the client computes `best = pickEndpoint(peer.endpoints, self.public_addr,
local prefixes)` (normative for interop with the expected path behaviour; vectors from
`client/daemon/endpoint_test.go`):

1. **Same NAT:** if `self.public_addr` is valid and some candidate's IP equals it, the peer
   is behind the same NAT (most routers don't hairpin). Return the first candidate whose
   IP is private (RFC 1918 / ULA) **and** inside one of this host's local subnets; else
   the first private candidate; if none is private, fall through.
2. Return the first candidate that is neither private nor loopback.
3. Return the first candidate.
4. No candidates: no endpoint.

Local subnets are the up, non-loopback interfaces' prefixes excluding link-local,
loopback, `100.64.0.0/10` and IPv4 `/32` (`client/daemon/daemon.go:720-742`).

Vectors (candidates `[10.0.5.7:41820, 203.0.113.64:41820, 192.168.0.20:41820]`, local
subnet `192.168.0.10/24`): self public `198.51.100.200` → `203.0.113.64:41820`; self
public unknown → `203.0.113.64:41820`; self public `203.0.113.64` (same NAT) →
`192.168.0.20:41820`; same NAT with no local subnet → `10.0.5.7:41820`; same NAT with only
the public candidate → that one; only `10.0.5.7:41820` and no self public → it.

The direct-candidate list given to path selection is `[best] + peer.endpoints`,
deduplicated and cut to the first **4** (`client/daemon/daemon.go:578-579`); the initial
WireGuard endpoint is the currently selected path if any, else the first of those, else the
relay path. Path walking (5 s per candidate, relay fallback, authenticated punching) is
specified in 07 (`client/relaynet/paths.go:19-25,118-171`). On the kernel datapath an
existing peer's endpoint is only overwritten by a new map if it has had no handshake for
3 min (roaming wins) (`client/datapath/linux.go:180-214`).

## 13. Inbound packet filter

### 13.1 Normative semantics (both datapaths)

Applies to packets **arriving from the mesh** (decrypted, on the mesh interface).
Outbound traffic is not filtered, with one exception since v0.5.6: what a node sends on a
connection it has cut (rule 6). Rule 9 concerns the host's other interfaces.

1. **Destination check (new in v0.3.0, finding #22).** A *new* connection MUST be admitted
   only if the packet's destination is the node's own mesh address (the `self.mesh_ip4` it
   has assigned; v0.5.6 assigns no IPv6 address, §11). Packets to any other address — other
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
   kept all established connections until they idled out.) **Stated in v0.5.6:** a cut
   connection MUST stay cut for as long as either end keeps sending on it. In particular
   what this node itself still sends on it (a retransmission, a keepalive, a UDP service's
   reply) MUST NOT bring it back, neither as the old connection nor as a new one that this
   node appears to have opened and whose answers then pass under rule 2; a client SHOULD
   drop those outgoing packets too. Up to v0.5.5 the kernel datapath did not meet this
   (§13.3).
7. When the node's mesh address changes, tracked connections to the old address MUST be
   cut.
8. Until the mesh address is set and the first map is applied, and whenever the applied
   rule list is empty, no new inbound connection is admitted.
9. **The mesh address answers only on the mesh interface (new in v0.5.6).** Rules 1–8 judge
   what arrives from the mesh. A client MUST NOT let a packet addressed to its mesh address
   in through any other interface of the host, where the host's network stack would
   otherwise accept it (Linux does, for any local address on any interface): a host on the
   same link as another interface would reach the mesh address with no rule applied. The
   host's own connections to its mesh address (loopback) are not concerned. v0.5.6 enforces
   this on Linux, on both datapaths (§13.3); see there for what it does on failure and on
   macOS.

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

**Interop note (mixed versions):** the filter is destination-side, so these rules bind only
the receiving node. In a mesh with v0.2.x nodes, revocation (rule 6) and the destination
check (rule 1) protect only v0.5.6 nodes; connections into a v0.2.x node survive a policy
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

- Hook: every packet the OS sends into the tunnel is recorded (`Outbound`); every
  decrypted packet is checked (`Inbound`) before it is written to the TUN
  (`client/datapath/userspace.go:52,61-67`). The datapath passes the mesh address to the
  filter on `SetAddress` (`client/datapath/userspace.go:95-103`); a new filter admits
  nothing until it has a local address, and nothing new until it also has rules
  (`client/filter/filter.go:88-91`). Since v0.5.4 a filter may start with the flows of the
  previous daemon process (§13.4); the same two conditions hold for them.
- **Destination:** any inbound packet whose destination is not the local address is
  dropped — including packets that would match an existing flow
  (`client/filter/filter.go:345-348`). `SetLocal` removes every flow whose local address is
  no longer local (`client/filter/filter.go:107-119`).
- Flow key: `(protocol, remote addr:port, local addr:port)`. Each flow records whether the
  remote side opened it (*inbound*). **Changed in v0.5.4** for ICMP/ICMPv6: only echo
  requests and echo replies have a flow, and the 16-bit echo identifier (bytes 4–5 of the
  ICMP header) stands in the port slot of **the side that sent the request**, the other
  port being 0. A ping from a peer with identifier `x` is the flow `(icmp, peer:x, self:0)`
  and a ping to that peer with the same identifier is `(icmp, peer:0, self:x)`: two flows,
  each admitting only its own direction (`client/filter/filter.go:256-282`). (Up to v0.5.3
  the identifier stood in for both ports, for every ICMP type.)
- **Lifetimes** (`client/filter/filter.go:38-53,300-338,488-502`): idle timeouts TCP
  **15 min**, UDP **2 min**, ICMP **30 s**, counted from the last packet **this node** sent
  on the flow (and from the admitting packet for a peer-opened flow): packets from the
  remote side never extend a flow. TCP: a RST in either direction ends the flow at once (the
  RST itself passes inbound); the first FIN in either direction marks the flow *closing*,
  which then expires **30 s** later and is never extended again.
- **Outbound tracking** (`client/filter/filter.go:300-338`): an outbound TCP packet starts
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
  removed and the SYN dropped (`client/filter/filter.go:362,377-391`).
- **Revocation** (`client/filter/filter.go:93-105`): on every `SetRules`, each peer-opened
  flow is re-judged with the new rules and marked *revoked* if they no longer admit it
  (and un-marked if they do again). A revoked flow is a tombstone: it passes nothing
  inbound except a fresh, allowed opening; this node's packets on the tuple keep the
  tombstone alive (so a local server still answering cannot re-open it as an outbound
  flow) but pass nothing back. Flows this node opened are never revoked.
- **Table limits** (`client/filter/filter.go:49-53,451-486`): at most **4096** flows per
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
  and the flow is gone 30 s + 1 s later; a peer sending ACKs every 1.5 min (no local
  packets) loses its flow after 15 min, while local packets keep it; a local mid-stream ACK
  opens nothing.
- A SYN on a tracked tuple after the rules dropped tcp/22 is refused.
- Eviction: one remote address flooding the table holds at most 4096 flows and evicts only
  its own (oldest first); on a full table a new remote address is admitted.
- A non-first fragment drops.
- Restart (new in v0.5.4, §13.4): `TestSaveRestore` and `TestRestoreKeepsExpiry`
  (`filter_test.go:327-425`), listed there.

### 13.3 Kernel datapath (Linux) (`client/datapath/linux.go:144-148,156-173,250-350`, `client/netlink/nftables.go:177-235,607-775`, `client/netlink/conntrack.go:133-212`)

An nftables `inet` table named `subspace` is replaced atomically (one transaction:
add/delete/add table) on every map and whenever the mesh address changes. **Changed in
v0.5.6:** the `output` chain, the first rule of `mesh` and the second rule of `input` are new
(up to v0.5.5 the table had four chains: `input` with its jump only, `forward`, `mesh`
without the mark rule, `allow`).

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

**Conntrack revocation (rule 6; changed in v0.5.6):** when `SetInbound` is called with rules
that differ from the previous call (deep equality), the client dumps the conntrack table
(all families, current network namespace) and selects every entry whose original direction
is *from* an address inside a prefix that some peer has had as `AllowedIPs` in this daemon
session (and not the node's own address), *to* the mesh address, and which the new rules
would not admit (same predicate as the userspace filter, `filter.Allows`: ICMP/ICMPv6 from
any source with a rule; TCP/UDP by destination port). On a mesh address change the same dump
selects entries from mesh sources to the old address. Entries this node originated are never
selected. What is done to a selected entry changed:

- **v0.5.6 marks it** (`flushLocked`, `client/datapath/linux.go:269-303`; `MarkConntrack`,
  `client/netlink/conntrack.go:164-212`): it sets conntrack mark bit 30 (`CutMark` =
  `1 << 30` = `0x40000000`, `client/netlink/nftables.go:219-220`) with a ctnetlink update of
  the existing entry (`IPCTNL_MSG_CT_NEW` without `NLM_F_CREATE`, original tuple and zone as
  dumped, `CTA_MARK` and `CTA_MARK_MASK` both `0x40000000`). With the mask the kernel
  changes only that bit; "kernels that ignore the mask set the mark to bits", says the
  source. An entry that vanished meanwhile (`ENOENT`) is skipped. The table then drops the
  connection's packets where they come in (first rule of `mesh`, before the
  `established,related` accept) and where this node sends them (`output`), so nothing
  passes in either direction. The entry is not deleted and v0.5.6 never clears the bit: it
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
  (commit f2728aa). Kernel-datapath nodes of those versions, and a v0.5.6 node on the
  fallback, therefore do not meet rule 6 for a connection whose local end keeps sending.

When at least one entry was marked or deleted the client logs `cut connections the inbound
policy no longer allows` with the count. Errors of the address-change flush are ignored;
errors of the rule-change flush are logged as a failed filter configuration (the nftables
table is already in place).

*(Informative.)* The mark is a bit of the kernel's one conntrack mark per connection, which
other software on the host may also use: a ruleset that sets bit 30 on a mesh connection,
or rewrites the whole mark, would cut or revive it. v0.5.6 has no setting for the bit.

**The mesh address on other interfaces (rule 9; new in v0.5.6).** Linux accepts a packet for
any local address on any interface, so a host on the same link as another interface of the
node could reach the mesh address (the managed sshd, anything bound to it) without passing
`mesh`. The second rule of `input` drops every packet addressed to the mesh address that
arrives on an interface other than the mesh interface and `lo`, in any conntrack state, and
counts it. `lo` stays open because the host's own connections to its mesh address travel
over it. Informative consequences of the rule as built: it covers the current mesh address
only, not a previous one left on the interface (05 §5.2); and bridges count as other
interfaces, so containers or VMs on the host that reach the host's mesh address through one
are dropped as well.

**Userspace datapath on Linux: the guard-only table (new in v0.5.6;**
`client/datapath/linux.go:45,50-76,93-98`, `client/netlink/nftables.go:230-234,612-616,753-775`**).**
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
can reach it unfiltered` and runs without it. On the kernel datapath the same failure fails
`SetAddress`. macOS, the other userspace platform, installs nothing
(`client/datapath/darwin.go:24-63`); see §15.

**What is normative here.** Rule 6 (a cut connection passes nothing in either direction,
whatever this node itself sends on it) and rule 9 (the mesh address is not reachable around
the filter) bind a client; the table layout, the names, the mark bit, the counters and the
`lo` exception are how v0.5.6 does it on Linux. A client that tracks connections itself, as
the userspace filter does, needs no mark.

**Interop notes — userspace vs kernel differences (both are v0.5.6 behaviour):**

| Aspect | userspace | kernel (nftables + conntrack) |
|---|---|---|
| ICMP from a source with a rule | echo request only | **all** ICMP/ICMPv6 types |
| ICMP errors related to our flows | accepted only when they quote a packet sent to the error's sender on a live, unrevoked flow (§13.2; dropped up to v0.5.3) | accepted (`related`) |
| ICMP this node sends | only an echo request opens a flow, and only the matching echo reply returns on it (up to v0.5.3: any ICMP sent admitted any ICMP type with the same bytes 4–5 for 30 s) | kernel conntrack |
| New TCP without SYN | dropped (also SYN+ACK, SYN+FIN, SYN+RST) | accepted if it matches a rule (conntrack "new"; depends on `nf_conntrack_tcp_loose`) |
| IPv4 fragments | non-first fragments dropped | reassembled by conntrack, accepted |
| IPv6 extension headers | dropped | handled by the kernel |
| Flow timeouts | 15 min / 2 min / 30 s idle, extended only by this node's packets; FIN → 30 s; RST ends | kernel conntrack defaults (packets in both directions refresh) |
| Packets of existing connections to a non-local address | dropped | accepted (`established,related` precedes the destination check; forwarded replies to connections the host forwarded out, e.g. from containers, pass) |
| New connections to a non-local address / forwarded | dropped | dropped (input: no jump to `allow`; forward: `counter drop`) |
| Host ports published by Docker (DNAT to a container) | reachable if a rule allows the port (the filter sees the mesh address before the host's DNAT; no subspace forward chain) | **not reachable** (DNAT'd packets traverse `forward`, where new connections are dropped) |
| Revocation on rule change | every `SetRules`; revoked flows kept as tombstones | only when the rules differ; conntrack entries marked (mark bit 30) and dropped in both directions, kept while either end sends (v0.5.6; up to v0.5.5, and as the fallback, deleted, which holds only until this node's next packet on the connection) |
| Packets to the mesh address arriving on another interface | Linux: dropped by a guard-only `subspace` table, best effort (v0.5.6; not filtered up to v0.5.5). macOS: no rule | dropped by the table's `input` chain (v0.5.6; not filtered up to v0.5.5) |
| nftables table `subspace` | Linux: one chain, `input`, with the guard (v0.5.6; none up to v0.5.5). macOS: none | five chains (v0.5.6; four up to v0.5.5) |
| Flow table limits | 4096 per remote address, 65 536 total, LRU eviction | kernel `nf_conntrack_max` |
| Daemon restart | flow table saved to `flows.json` and taken over by the next process within 2 min, peer-opened flows shut until the rules have judged them (§13.4; lost up to v0.5.3) | nothing saved: per upstream, conntrack outlives the daemon (`client/datapath/datapath.go:78-82`); unchanged in v0.5.4 |

docs/spec.md §4 says both implementations enforce identical rules; v0.5.6 differs as
above. The allow/deny decision for a TCP SYN, a UDP datagram or an echo request **to the
mesh address** is identical, as is the revocation outcome for peer-opened TCP/UDP
connections (on the kernel datapath since v0.5.6 also while this node keeps sending on
them, unless it had to fall back to deleting).

### 13.4 Flow table across a daemon restart (userspace datapath; new in v0.5.4)

Up to v0.5.3 the userspace filter's flow table died with the daemon process, so a restart
(an update re-executes the daemon, 10 §6) cut the established TCP connections through the
tunnel: afterwards their packets belonged to no flow and were not connection openings, in
either direction (§13.2; upstream's account names the connections into the node,
`client/filter/filter.go:136-139`). Since v0.5.4 the table is saved when the datapath closes
and the next daemon process takes it over.

The requirements on what a restored table may admit are in §13.1. Everything else here is
**informative**: the file is private to one host's daemon, no other component reads it, and
a replacement client MAY keep connections across a restart some other way or not at all. A
replacement that takes over a state directory (12 §12.5.1) need not read the file and may
delete it.

- **File:** `flows.json` in the daemon's state directory (`client/daemon/daemon.go:213-215`),
  mode 0600, written in one `os.WriteFile` call (no temporary file, no rename, no fsync).
- **Written** every time a userspace datapath is closed, after the WireGuard device and the
  TUN are closed (`client/datapath/userspace.go:163-173`): when the daemon exits on SIGINT
  or SIGTERM, on `reexec` (the restart `subspace update` asks for), on `down` and `logout`,
  and when a tunnel start fails after the datapath was opened. A write error is only logged
  (`saving the filter's connections for the next run`).
- **Removed** by `down` and by `logout`, right after the tunnel is stopped, on either
  datapath: a tunnel taken down on purpose carries nothing over
  (`client/daemon/daemon.go:989-1009`). So the file outlives the process only across a
  daemon exit or a `reexec`.
- **Read** once, when a userspace datapath is opened, after the TUN device and before the
  UDP socket, and **deleted as soon as it has been read**, whatever it holds
  (`client/datapath/userspace.go:52-60`). The kernel datapath neither reads nor writes it;
  a file left by a userspace run then stays until the next `down`, `logout` or userspace
  start. When at least one flow is taken over the daemon logs
  `carried over the filter's connections from the previous run` with `flows=<n>`.
- **Content** (`client/filter/filter.go:121-152`): one compact JSON object,

  ```
  {"at":"<time>","flows":[{"proto":6,"remote":"10.96.0.2:40000","local":"10.97.0.2:22","exp":"<time>","inbound":true,"closing":true}, …]}
  ```

  `at` is when the table was saved and `exp` the flow's expiry, both as Go `time.Time` JSON
  (RFC 3339 with fractional seconds and the zone offset of the daemon's local time);
  `proto` is the IP protocol number (1, 6, 17 or 58); `remote` and `local` are `addr:port`
  strings (`[addr]:port` for IPv6), with the echo identifier in the port slot for ICMP as
  in §13.2; `inbound` (the remote side opened it) and `closing` (a FIN was seen) are
  omitted when false. Flows already expired are left out; `flows` is `[]` when none
  remain. Whether a flow was revoked is not saved: only peer-opened flows can be, and those
  come back shut in any case.
- **Ignored as a whole** (`client/filter/filter.go:154-169`, `client/datapath/userspace.go:33-35`)
  when it is not JSON of this shape, when `at` is in the future, or when `at` is more than
  **2 minutes** before the moment it is read (`flowFileMaxAge`; exactly 2 minutes is still
  taken). Nothing else in the file is trusted either:
- **Per flow** (`client/filter/filter.go:170-181`): a flow is skipped if `remote` or
  `local` is absent or empty (one that does not parse makes the whole file invalid), if
  `exp` is not in the future, if `exp` is
  further away than the idle timeout a flow of its protocol can have (15 min for TCP,
  2 min for UDP, 30 s for anything else), or if the same key was already taken. A flow
  that is taken keeps its saved expiry (restoring does not extend it) and its `closing`
  state, and counts against the per-address and table limits of §13.2 like a new flow.
- **What a restored flow may pass, and when:**
  - Nothing at all passes before the mesh address is set (`SetLocal`, on the first map
    applied): every inbound packet is first checked against the local address. Setting it
    removes every restored flow whose local address is a different one
    (`client/filter/filter.go:107-119,345-348`).
  - A flow **this node opened** is live from then on: replies on it pass without any rule,
    as before the restart.
  - A flow **the remote side opened** is restored *revoked* (`client/filter/filter.go:178`):
    it passes nothing until the first `SetRules` judges it against the rules of the map
    being applied, exactly as on a rule change (§13.2 Revocation). If those rules would
    admit it as new it is live again; if not it stays a tombstone. Until then, and
    afterwards for a tombstone, only a fresh opening that the rules allow gets through on
    that tuple, and this node's own packets on it keep the tombstone without opening
    anything.
  - The daemon applies its cached map during start when that map still verifies and its
    lease has not expired (12 §12.1.2), which sets the address and the rules at once;
    otherwise both wait for the first map from the coordinator.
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
re-executed (`test/mesh/run.sh:113-137`): a TCP connection opened into it before the restart
still delivers data sent 6 s later, and a connection the node closes after a restart is
seen closed by the other side.

## 14. Mesh DNS

### 14.1 Stub resolver (`client/meshdns/meshdns.go`, `core/dns/dns.go`)

The daemon runs a DNS stub on UDP and, **new in v0.5.0**, TCP (2-byte length-prefixed
messages, several per connection, 10 s idle timeout; `client/meshdns/meshdns.go:181-208`); a
TCP listener that can't be bound is logged and skipped. On each applied map with a non-empty `mesh_domain`
it loads `dns` records (names lowercased; several records per name allowed) and the mesh
domain. Behaviour (normative for the split-horizon guarantee):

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
- **Overridden outside names (new in v0.5.1; `client/meshdns/meshdns.go:257-267,308-321`).**
  For a name outside the mesh domain the stub looks for a map record named like the query
  name or, failing that, like the nearest enclosing name (labels are removed from the left
  one at a time, down to the last label); records in the mesh domain are not considered. If
  there is one, the stub answers itself and does not forward, whatever the qtype: RCODE 0
  with the record's A answers (qtype A) or AAAA answers (qtype AAAA); any other qtype (HTTPS,
  MX, …), or no address of that family, gives RCODE 0 with no answers. TTL, header flags and
  the answer name (the query name, uncompressed) are as for mesh names. `0.0.0.0` and `::`
  are returned like any other address. So an override covers its name **and every name
  under it** (`ad.example.com` also answers `x.y.ad.example.com`), and the nearest one wins.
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

### 14.2 OS installation (`client/oshook/oshook.go:139-482`)

**Domain validation (new in v0.3.0).** Before installing, the client MUST validate
`mesh_domain` and every `search_domains` entry as a domain name (they become a file name
under `/etc/resolver`, `resolvectl` arguments and `/etc/resolv.conf` content): 1–253
characters, at least two dot-separated labels, each label either 1–63 characters of
lowercase `a-z`, `0-9` and inner `-`, or one of the reserved labels `www`, `api`, `relay`,
`_acme-challenge`, `_zp`, `hyperspace`, `subspace`, `zeropoint`, `localhost` (matched
case-insensitively) (`client/oshook/oshook.go:181-226`, `core/validate/validate.go:16-60`).
**New in v0.4.0:** first, `mesh_domain` and every search domain are lowercased and a
trailing dot is removed (DNS names are case-insensitive); a search domain that is still
invalid is **dropped** (logged once per distinct set: `ignoring invalid search domains from the
coordinator`) and duplicates are removed, keeping the order of first occurrence
(`CleanDomains`, `client/oshook/oshook.go:195-214`; `client/daemon/daemon.go:505-517`). The
cleaned values are what the hook installs. If `mesh_domain` is still invalid, **nothing** is
installed for that map (the error is shown in status and retried on the next map).
Coordinator-side name rules (13) only produce valid names, so this matters only against a
misbehaving coordinator. **Interop note:** v0.3.x clients refuse the whole installation if any
search domain is invalid, and refuse an upper-case `mesh_domain`.

Installed after a map is applied, and re-installed only when `mesh_domain` or the
`search_domains` list changes (`client/daemon/daemon.go:621-636`); **every 2 s** the client
checks the installation is intact and re-applies it if another program overwrote it; during
the first minute after the tunnel comes up an overwrite is expected (systemd-resolved
reacting to the new interface) and is not counted in status (`client/daemon/daemon.go:1423-1464`).
Only the resolv.conf method can detect an overwrite (the others always report intact).
Removed when the tunnel goes down. Method by host:

| Host | Stub listens on | Installation |
|---|---|---|
| macOS | `127.0.0.1:53530` | write `/etc/resolver/<mesh_domain>` (mode 0644): `# Managed by subspace. Removed when the tunnel goes down.\nnameserver 127.0.0.1\nport 53530\ntimeout 2\n`. Search domains are **not** installed. |
| Linux, lookups go through systemd-resolved: `resolvectl` is in `PATH` **and** either `/etc/resolv.conf` has a `nameserver 127.0.0.53` or `nameserver 127.0.0.54` line, or a `hosts:` line of `/etc/nsswitch.conf` lists `resolve` before `dns` (scanning `hosts:` lines in order, the first of the two tokens found decides) | `127.0.0.1:53530` | `resolvectl dns <if> 127.0.0.1:53530`; `resolvectl domain <if> ~<mesh_domain> <search…>`; `resolvectl default-route <if> false`. Removal: `resolvectl revert <if>`. |
| Linux otherwise | `127.77.0.53:53` | back up `/etc/resolv.conf` to `<state dir>/resolv.conf.orig` and write a managed file in place (through the symlink if it is one): first line `# Managed by subspace (restored on subspace down; original in <backup>)`, then `nameserver 127.77.0.53`, the original's other lines except comments, `nameserver`, `search` and `domain` lines, then `search <map search domains> <original search/domain entries>`. The original nameservers (port 53) become the stub's upstreams. |

**Change from v0.2.1:** a `/etc/resolv.conf` that is merely a symlink into
`/run/systemd/resolve/` no longer selects the resolved method. In systemd-resolved's
"uplink" mode (Amazon Linux 2023's default) that file lists the upstream servers and glibc
queries them directly, bypassing per-link DNS; v0.5.6 uses the resolv.conf method there,
writing through the symlink into resolved's file (which resolved may regenerate; the 2 s
check re-applies it).

**Interop note:** on macOS short names (`ssh vps`) do not resolve because search domains
are not installed; docs/spec.md §0 says the resolver adds every visible tranche as a search
domain.

**All queries (new in v0.5.0).** When the map has `dns_upstreams`, the client routes all of
the system's DNS to the stub (`client/daemon/daemon.go:471-503`, hooks at
`client/oshook/oshook.go:278-378`, `client/oshook/darwin_dns.go`):

| Host | Additional listener | Installation for all queries | The system's own resolvers (§14.3) |
|---|---|---|---|
| macOS | `127.0.0.1:53` (UDP and TCP) | for every enabled network service (`networksetup -listallnetworkservices`, skipping `*` disabled ones): save its DNS servers (`networksetup -getdnsservers`) to `<state dir>/macos-dns.json` (0600; services already saved keep their saved values; a saved `127.0.0.1` counts as none), then `networksetup -setdnsservers <svc> 127.0.0.1`. Removal and crash recovery put each saved list back (`Empty` for none) and delete the file; a failed restore keeps the file for the next attempt. Checked at most every 20 s (every saved service still `127.0.0.1`; a service that no longer exists is ignored) | the primary service's DHCP servers, `State:/Network/Service/<PrimaryService>/DNS` `ServerAddresses` via `scutil` (port 53, loopback skipped), else the servers saved from manual settings; cached 30 s |
| Linux, systemd-resolved | none | as above, plus routing domain `~.` first and `resolvectl default-route <if> true` | nameservers of `/run/systemd/resolve/resolv.conf` (loopback skipped; link-local keep their zone); cached 30 s |
| Linux otherwise | none | unchanged (the managed resolv.conf already sends everything to the stub) | the original nameservers, as before |

If the stub can't bind the additional listener (another program owns `127.0.0.1:53`), the
client logs it once and installs without all queries (system DNS untouched). Without
`dns_upstreams` an earlier takeover is undone (macOS restores the saved settings;
resolved gets `~.` removed and `default-route false`).

**Crash recovery (new in v0.5.0).** Before starting the stub, each new session undoes what
an earlier daemon process left installed (`Recover`, `client/daemon/daemon.go:309`): macOS
restores `macos-dns.json`; the resolv.conf method restores its backup; resolved needs
nothing (the per-link settings went with the old interface). Without this, a daemon killed
while it held the system's DNS would leave it pointing at a stub that isn't running, and
the next process couldn't resolve the coordinator to get a map.

### 14.3 Where non-mesh names go (new in v0.5.0; `client/meshdns/meshdns.go:225-376`)

For a query outside the mesh domain that no override answers (§14.1, v0.5.1), with `F` = the map's `dns_upstreams` (only when
§14.2's all-queries installation is active) and `O` = the system's own resolvers:

1. If the name is **local-only**, it goes to `O` only: a single label (no dot), or a name
   in or under `local`, `lan`, `home`, `home.arpa`, `internal`, `localdomain`,
   `localhost`, `corp`, `intranet`, `private`, `10.in-addr.arpa`, `168.192.in-addr.arpa`,
   `254.169.in-addr.arpa`, `d.f.ip6.arpa`, `8.e.f.ip6.arpa`, or `<16–31>.172.in-addr.arpa`
   (`client/meshdns/meshdns.go:325-356`).
2. Otherwise `F` in order, **1.5 s** per server. The first reply whose RCODE is not
   SERVFAIL or REFUSED ends the walk. If it is not NXDOMAIN, it is returned.
3. NXDOMAIN from `F` (a LAN or company-internal name the public resolvers don't know): `O`
   is asked; a NOERROR reply from `O` is returned, else the NXDOMAIN from `F`.
4. Only SERVFAIL/REFUSED from `F`, or no reply: `O` in order, **3 s** per server; the first
   reply that isn't SERVFAIL/REFUSED is returned, else the last SERVFAIL/REFUSED received
   (from `F` or `O`), else SERVFAIL.
5. If **no** server in `F` replied at all, `F` is skipped (straight to `O`) for **30 s**
   (captive portals, networks that block public resolvers). A new `F` clears the pause.

A reply is accepted from a server only if it is at least 4 bytes and carries the query's
ID. Without `dns_upstreams` only `O` is used (the v0.4.x behaviour).

---

## 15. Open questions

1. `revoked_serials` is enforced by v0.5.6 clients only against relay certificates
   (§12.3); whether clients should also check it elsewhere (e.g. service certificates of
   peers they connect to) is not specified upstream.
2. Whether the userspace/kernel filter differences in §13.3 are intended; a new client
   SHOULD follow §13.1 and MAY match either column for the listed edge cases.
3. Expected behaviour when two distinct tranches share a level: v0.5.6 closes the
   ceiling both ways (§2.4); docs/spec.md does not address it.
4. Whether coordinators are meant to guarantee monotonic `issued` across clock
   adjustments (§3, §10); v0.5.6 relies on the wall clock.
5. Rule 9 of §13.1 on macOS: v0.5.6 installs no rule there, and whether macOS accepts
   packets for the utun address on another interface was not examined. Upstream's commit
   speaks of "both datapaths on Linux" only.
6. On the kernel datapath a previous mesh address that is still on the interface (05 §5.2)
   is covered neither by the `allow` jump nor by the guard of §13.3; whether the guard was
   meant to cover it is not stated upstream.

## 16. Docs vs code

- docs/spec.md §3c says a zeropoint node "only learns its route targets". v0.5.6 shows a
  gate node every node with a non-empty grant in either direction; with the default policy
  that is only its owner's (service user's) non-gate nodes plus route targets.
- docs/spec.md §4 says both filter implementations enforce identical rules; see §13.3. It
  places nftables on the kernel datapath only ("Linux (kernel WireGuard): nftables rules with
  conntrack on the subspace interface"); since v0.5.6 the userspace datapath on Linux also
  installs a `subspace` table, with the one guard rule (§13.3). Neither the conntrack mark,
  the `output` chain nor the guard is in docs/spec.md, which was not changed in v0.5.6.
- docs/spec.md §3e says of a route's review date "at the date the route stops (fail
  closed)". Since v0.5.6 the coordinator sends new maps at that date (03 §5.5); up to
  v0.5.5 the destination kept the rule until its next map.
- docs/relay.md says observations "are merged into that peer's candidates" and does not
  mention that since v0.5.6 they count only at an address the peer is known at (§6.2).
- Neither docs/spec.md nor the package comment of `client/filter` (`client/filter/filter.go:3-22`,
  which still reads "ICMP echo requests pass from sources that have any inbound rule;
  everything else is dropped") describes what v0.5.6 does with echo replies and ICMP
  errors (§13.2) or the flow table saved across a restart (§13.4); both exist only in code.
- docs/spec.md §0 promises search domains everywhere; macOS does not install them (§14.2).
- docs/spec.md §0 (the v0.5.1 paragraph on overrides) says clients answer overrides "on
  desktop … while `dns upstream` is on". With the resolv.conf method every query reaches the
  stub in any case, so overrides also apply there with `dns upstream off` (§14.1). The same
  paragraph describes Android; the v0.5.6 source tree contains no Android client.
- Resolved in v0.4.0's docs/relay.md: clients report `mapped`/`nat` only on the userspace
  datapath (§6.3). On the kernel datapath the relay echoes leave from the PQ socket, whose NAT
  mapping is not WireGuard's, so offering it as a WireGuard candidate would be wrong; kernel nodes
  therefore never get relay-observed mapping candidates (Linux nodes behind NAT default to the
  userspace datapath, 05 §8). Earlier docs/relay.md said kernel nodes report it.
- `tranche.routable` does not enter map computation; it is enforced only when a route is
  created (`server/db/db.go:823`).
